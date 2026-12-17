"""Local runtimes for ``Client(runtime="local_nano")``: the Milliframe CLI (:class:`SubprocessMfBackend`), and the
interface a runtime of your own implements (:class:`LocalNanoBackend`)."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Mapping, Sequence, TypeVar

from .errors import LocalRuntimeError, ValidationError
from .types import InferenceEvent, Status

_Backend = TypeVar("_Backend", bound="LocalNanoBackend")

#: What stands in an error for the line the CLI was given on standard input, should it repeat it: the line holds the
#: options, doc-redact's terms among them.
_LINE_SENT = "<the line sent on standard input>"

#: The largest integer the CLI reads, either way. It refuses a larger one and quotes its digits in the refusal.
_LARGEST_INT = (1 << 63) - 1

#: How a CLI from before ``--files-from -`` refuses it: it looks for a file named ``-``.
_DASH_AS_FILE = re.compile(r"^(?:mf: )?-: ", re.M)

_NO_PACKS = "SubprocessMfBackend requires at least one verified pack path via packs=[...]."

_NO_EVENT = (
    "Local CLI exited cleanly but emitted no JSON event. It reads its file on standard input, so whatever runs it must "
    "pass that on (docker run -i, for one)."
)

#: Whether a CLI can be kept running between calls: its pipes are waited on as ``subprocess`` waits on them, with
#: poll(2) (select(2) where there is none). Windows waits so on sockets alone, so there each call starts the CLI.
_KEPT_RUNNING = os.name == "posix"
_Selector = selectors.PollSelector if hasattr(selectors, "PollSelector") else selectors.SelectSelector

#: How much of a running CLI's standard error is kept for an error to quote: its latest lines, each whole.
_HEARD_BYTES = 64 * 1024

#: How long a CLI whose standard input is closed has to end, as it does at the end of a list, before it is killed.
_GRACE_SEC = 2.0


def _beyond_the_cli(value: Any) -> bool:
    """Whether options hold an integer the CLI cannot read (beyond ``_LARGEST_INT`` either way)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) > _LARGEST_INT
    if isinstance(value, Mapping):
        return any(_beyond_the_cli(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_beyond_the_cli(item) for item in value)
    return False


def _unsendable(model_options: Mapping[str, Any], models: Sequence[str]) -> str | None:
    """Why the CLI would refuse these options and name what they hold in the refusal, said without naming it; or None.

    The CLI names an options key that is no pack the call runs, and quotes an integer too large for it. Either could be
    a term put in the wrong place.
    """
    if models and any(key not in {model.partition("@")[0] for model in models} for key in model_options):
        return (
            f"model_options has a key that is no pack this call runs ({', '.join(models)}): each key of model_options "
            "is a pack ID from models."
        )
    if _beyond_the_cli(model_options):
        return "model_options holds an integer beyond 2^63 - 1 either way, which the local CLI does not read: send it as text."
    return None


def _files_from_line(path: Path, model_options: Mapping[str, Any] | None) -> bytes:
    """The one line of ``mf analyze --files-from -``: a JSON object naming the file, and its options where there are any.

    The CLI reads a line that opens with a brace as such an object, the options in place of ``--model-options``, so they
    never stand on its command line, which every user of the machine can read (``ps``). The name goes in the object
    even without options: as a bare line, a name with white space at either end, a line break inside or a brace in
    front would reach the CLI as another name. The line is ASCII, every other character escaped as JSON allows, so no
    locale changes it on the way.
    """
    name = str(path)
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise LocalRuntimeError(
            "The local CLI is told the file's name as UTF-8 text, and this file's name is not: pass the file's bytes."
        ) from None
    try:
        asked: dict[str, Any] = {"file": name}
        if model_options:
            asked["model_options"] = dict(model_options)
        text = json.dumps(asked, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as err:
        raise ValidationError(f"model_options must be JSON to reach the local CLI: {err}.", code="invalid_request") from None
    return (text + "\n").encode("ascii")


def _refuse_untaken(model_versions: Mapping[str, str] | None, session_id: str | None) -> None:
    """Refuse what the CLI has no way to take, before it starts, rather than run without it: it runs the pack files it
    is given, whatever a pin names, and names each event's session after the file it read."""
    if model_versions:
        pins = ", ".join(f"{model}@{version}" for model, version in sorted(model_versions.items()))
        raise ValidationError(
            f"The Milliframe CLI runs the pack files it is given (packs=[...]), so a version pin ({pins}) selects "
            "nothing there: give it the pack file of that version.",
            code="invalid_request",
        )
    if session_id is not None:
        raise ValidationError(
            "The Milliframe CLI names each event's session after the file it read and takes no session_id: that is a "
            "self-hosted server's (x-mf-session-id).",
            code="invalid_request",
        )


def _unrepeated(said: str, line: bytes) -> tuple[str, bool]:
    """The CLI's words with the line it was sent left out, as written or as quoted, and whether it was there.

    A CLI from before options could go on standard input takes the whole line for a file's name and names it when it
    refuses. The CLI today never repeats the line. It names no value of the options either, but for the two that
    :func:`_unsendable` refuses before it starts.
    """
    text = line.decode("ascii").rstrip("\n")
    repeated = False
    for form in (text, json.dumps(text)[1:-1]):
        if form in said:
            repeated = True
            said = said.replace(form, _LINE_SENT)
    return said, repeated


def _refused(stderr: bytes, status: int, line: bytes) -> LocalRuntimeError:
    """The error for a CLI that ended with ``status`` (not 0) before it answered ``line``: its own words, the line left
    out of them."""
    said, repeated = _unrepeated(stderr.decode("utf-8", "replace"), line)
    words = said.strip() or f"exit status {status}"
    if repeated:
        words += (
            " (that line named the file and held its options: a CLI that takes it for a file's name reads no options on "
            "standard input. Update the Milliframe CLI.)"
        )
    elif _DASH_AS_FILE.search(said):
        words += " (a CLI that looks for a file named - reads no files on standard input. Update the Milliframe CLI.)"
    return LocalRuntimeError(f"Local CLI refused analysis: {words}")


def _event_of(printed: bytes) -> dict[str, Any]:
    """The event a line of the CLI's standard output holds, as it printed it. Read as bytes: the CLI writes UTF-8,
    whatever the locale says."""
    try:
        event = json.loads(printed)
    except ValueError as err:
        raise LocalRuntimeError("Local CLI emitted invalid JSON on stdout.") from err
    if not isinstance(event, dict):
        raise LocalRuntimeError("Local CLI emitted a non-object JSON payload.")
    return event


def _handed_on(folder: Path) -> tuple[str, bytes] | None:
    """What the CLI wrote into a run's own ``--out-dir``: a document pack's payload as ``(file name, bytes)``, or None."""
    written = sorted(folder.iterdir())
    if len(written) > 1:
        raise LocalRuntimeError(
            f"The local CLI wrote {len(written)} files ({', '.join(path.name for path in written)}); a run hands on one payload."
        )
    if not written or not written[0].is_file():
        return None
    return written[0].name, written[0].read_bytes()


def _emptied(folder: Path) -> bool:
    """Whether everything in ``folder`` could be taken out of it."""
    try:
        for entry in folder.iterdir():
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
    except OSError:
        return False
    return True


def _stamp(path: str | bytes | os.PathLike[str] | None) -> object:
    """What tells that a file changed: its device, inode, size and times (the change time, which no one sets), or why
    it cannot be read."""
    if path is None:
        return None
    try:
        found = os.stat(path)
    except OSError as err:
        return err.errno
    return found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns


def _world(binary: str, packs: Sequence[Path], license_path: Path | None) -> tuple[Any, ...] | None:
    """What a CLI reads once, as it starts, that would change what a later run answers: the folder it starts in, the
    environment it is handed, and the files it reads (itself, which an event names by its digest; its packs; its
    licence, ``--license`` or else ``MF_LICENSE_PATH``; the receipt key ``MF_RECEIPT_KEY_PATH`` names). A running CLI
    is asked again only while all of it is as it was. None where the current folder is gone: each call then starts the
    CLI."""
    try:
        here = os.getcwd()
    except OSError:
        return None
    # As the CLI is handed it: bytes, which need no decoding to be compared (only POSIX keeps a CLI running).
    environ = dict(os.environb)
    licence = license_path if license_path is not None else environ.get(b"MF_LICENSE_PATH")
    watched = (binary, *packs, licence, environ.get(b"MF_RECEIPT_KEY_PATH"))
    return here, environ, tuple(_stamp(path) for path in watched)


def _licence_ends(path: str | bytes | os.PathLike[str] | None) -> float | None:
    """When the licence a CLI starts under ends (its ``exp``, in Unix seconds), read and never checked: the CLI checks it
    as it starts, and one started after it ended would refuse to run, so a running CLI is not asked again from then on.
    None with no licence; 0 where none can be read, so that such a CLI answers the one call that started it."""
    if path is None:
        return None
    try:
        with open(path, "rb") as handle:
            claims = handle.read(64 * 1024).strip().split(b".")[1]
        ends = json.loads(base64.urlsafe_b64decode(claims + b"=" * (-len(claims) % 4)))["exp"]
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        return 0.0
    return float(ends) if isinstance(ends, int) and not isinstance(ends, bool) else 0.0


def _reap(process: subprocess.Popen[bytes], folder: str | None, owner: int) -> None:
    """End a running CLI and release all it holds, once: on :meth:`_Session.end`, when its session is collected, or as
    Python exits (``weakref.finalize`` calls it). Its standard input closed, the CLI ends as it does at the end of a
    list; one that has not within the grace is killed. Either way it is waited for, so that none is left a zombie. A
    CLI that another process started (this one was forked from it since) is that process's own: only this copy of its
    pipes is closed here, and the copy marked as one this process never waits for."""
    ours = os.getpid() == owner
    try:
        if ours:
            if process.stdin is not None:
                with contextlib.suppress(OSError):
                    process.stdin.close()
            try:
                process.wait(_GRACE_SEC)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    process.kill()
                process.wait()
        elif process.returncode is None:
            # As ``Popen`` marks a process it cannot wait for (``_deadstate``): never waited on, nor warned of, here.
            process.returncode = sys.maxsize
    finally:
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if ours and folder is not None:
            shutil.rmtree(folder, ignore_errors=True)


class _Session:
    """One ``mf analyze --files-from -`` kept running between calls: a line in, one event a line out.

    A session is used by one call at a time (the backend hands it out and takes it back), so its pipes need no lock.
    ``key`` is what the command line holds, ``world`` what else the CLI read as it started (:func:`_world`).
    """

    def __init__(
        self,
        command: list[str],
        *,
        key: tuple[Any, ...],
        world: tuple[Any, ...],
        folder: str | None,
        ends: float | None,
        closes: int,
    ) -> None:
        self.key, self.world, self.folder, self.ends, self.closes = key, world, folder, ends, closes
        #: Lines answered with an event; whether the last line sent never reached the CLI whole; its exit status.
        self.answered = 0
        self.unsent = False
        self.status: int | None = None
        #: Standard output past the last event read (stays empty), and the latest whole lines of standard error.
        self.printed = bytearray()
        self.heard = bytearray()
        self._mid_line = False
        self._dirty = False
        self.owner = os.getpid()
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self._end = weakref.finalize(self, _reap, self.process, folder, self.owner)
        assert self.process.stdin is not None
        # Written a piece at a time while what the CLI says is read, so neither waits on a full pipe.
        os.set_blocking(self.process.stdin.fileno(), False)

    def ask(self, line: bytes, deadline: float) -> tuple[str, bytes]:
        """Send one line and read what comes of it, by ``deadline`` (``time.monotonic()``).

        ``("event", the event's line)``: the CLI answered and waits for the next. ``("ended", what it printed last)``:
        the CLI ended first (:attr:`status`; :attr:`unsent` where the line never reached it whole). ``("late", b"")``:
        the deadline came first and the CLI is killed.
        """
        process = self.process
        stdin, stdout, stderr = process.stdin, process.stdout, process.stderr
        assert stdin is not None and stdout is not None and stderr is not None
        unsent = memoryview(line)
        writing = out_open = err_open = True
        self.unsent = False
        with _Selector() as selector:
            selector.register(stdout, selectors.EVENT_READ)
            selector.register(stderr, selectors.EVENT_READ)
            selector.register(stdin, selectors.EVENT_WRITE)
            while True:
                event = self._next_line()
                if event is not None:
                    self.answered += 1
                    return "event", event
                if not out_open:
                    if writing:
                        selector.unregister(stdin)
                        writing, self.unsent = False, True
                    if not err_open:
                        return self._ended(deadline)
                left = deadline - time.monotonic()
                if left <= 0:
                    self._kill()
                    return "late", b""
                for ready, _ in selector.select(left):
                    if ready.fileobj is stdin:
                        try:
                            unsent = unsent[os.write(ready.fd, unsent) :]
                        except BlockingIOError:
                            continue
                        except OSError:
                            # It reads no more (it ended, or is ending): it never had the whole line.
                            writing, self.unsent = False, True
                            selector.unregister(stdin)
                            continue
                        if not unsent:
                            writing = False
                            selector.unregister(stdin)
                        continue
                    data = os.read(ready.fd, 65536)
                    if ready.fileobj is stdout:
                        if data:
                            self.printed += data
                        else:
                            out_open = False
                            selector.unregister(stdout)
                    elif data:
                        self._hear(data)
                    else:
                        err_open = False
                        selector.unregister(stderr)

    def _next_line(self) -> bytes | None:
        """The next whole line of standard output, blank ones passed over, as the CLI run for one file is read."""
        while True:
            cut = self.printed.find(b"\n")
            if cut < 0:
                return None
            printed = bytes(self.printed[:cut]).strip()
            del self.printed[: cut + 1]
            if printed:
                return printed

    def _hear(self, data: bytes) -> None:
        """Keep the latest whole lines of standard error, at most ``_HEARD_BYTES`` of them. A line is never kept in
        part, so that :func:`_unrepeated` finds the line sent wherever an old CLI repeats it."""
        if self._mid_line:
            cut = data.find(b"\n")
            if cut < 0:
                return
            data, self._mid_line = data[cut + 1 :], False
        self.heard += data
        excess = len(self.heard) - _HEARD_BYTES
        if excess > 0:
            cut = self.heard.find(b"\n", excess - 1)
            if cut < 0:
                self.heard.clear()
                self._mid_line = True
            else:
                del self.heard[: cut + 1]

    def _ended(self, deadline: float) -> tuple[str, bytes]:
        try:
            self.status = self.process.wait(max(deadline - time.monotonic(), 0.0))
        except subprocess.TimeoutExpired:
            self._kill()
            return "late", b""
        return "ended", bytes(self.printed).strip()

    def _kill(self) -> None:
        with contextlib.suppress(OSError):
            self.process.kill()
        self.process.wait()

    def collect(self) -> tuple[str, bytes] | None:
        """The payload the CLI wrote into the session's own ``--out-dir`` for the line it just answered, taken out, so
        that the folder is empty for the next line."""
        assert self.folder is not None
        folder = Path(self.folder)
        try:
            return _handed_on(folder)
        finally:
            self._dirty = not _emptied(folder)

    def waiting(self) -> bool:
        """Whether the CLI may be asked another line: running, its licence not ended, its folder empty, and nothing
        printed since its last event (another line, or the end of its output, would answer no line sent)."""
        if self.printed or self._dirty or self.process.poll() is not None:
            return False
        if self.ends is not None and time.time() >= self.ends:
            return False
        with _Selector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)  # type: ignore[arg-type]
            return not selector.select(0)

    def end(self, *, kill: bool = False) -> None:
        """End the CLI (at once with ``kill``) and release its pipes and folder: :func:`_reap`, once. A process that has
        been waited for is never signalled (``Popen.kill`` asks first), nor is one another process started."""
        if kill and os.getpid() == self.owner:
            with contextlib.suppress(OSError):
                self.process.kill()
        self._end()


def _end_all(sessions: Sequence[_Session]) -> None:
    for session in sessions:
        session.end()


class LocalNanoBackend:
    """What ``Client(runtime="local_nano", local_backend=...)`` runs files through.

    :class:`SubprocessMfBackend` is the one Milliframe ships: the Milliframe CLI on this machine. Subclass this to run
    files through a runtime of your own (a test double, say): implement :meth:`analyze`, and :meth:`analyze_payload`
    where it hands a payload back, and :meth:`close` where it keeps something running between calls. The client holds
    every event a backend returns to what it says and, where it carries a receipt, to that receipt and the input.
    ``models`` are the packs a call names, in order: empty where it names none, and the runtime then runs every pack it
    is given, as the CLI and a server do. No pack is chosen for it.
    """

    def status(self) -> Status:
        """Report local backend readiness."""
        return Status(
            status="ok",
            message="Local runtime backend configured.",
            delivery_mode="local_nano",
            raw={"status": "ok", "delivery_mode": "local_nano"},
        )

    def analyze(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        session_id: str | None,
    ) -> InferenceEvent:
        raise NotImplementedError("Subclasses of LocalNanoBackend must implement analyze().")

    def analyze_payload(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        session_id: str | None,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """Run as :meth:`analyze` does, and hand back what a pack handed on in place of the input as well.

        Returns the event as the runtime wrote it and the payload as ``(file name, bytes)``, or ``None`` where the run
        handed nothing on. The client holds both to the event's custody record before returning them
        (``Client.analyze(..., payload=True)``). A backend that runs nothing able to hand a payload back says so.
        """
        raise LocalRuntimeError(
            f"{type(self).__name__} hands no payload back. payload=True runs on a self-hosted server "
            "(Client.from_local_server(...)) or with the Milliframe CLI (SubprocessMfBackend)."
        )

    def close(self) -> None:
        """Release what the runtime keeps between calls. :meth:`Client.close` calls it, as does leaving a ``with`` block
        of either. Nothing here: :class:`SubprocessMfBackend` ends the CLI processes it keeps running."""

    def __enter__(self: _Backend) -> _Backend:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class SubprocessMfBackend(LocalNanoBackend):
    """Local backend delegating offline analysis to the ``mf`` CLI binary.

    The file and its ``model_options`` reach the CLI on its standard input (``mf analyze --files-from -``), never on its
    command line: other users of the machine can read a command line, and doc-redact's options name what a document is
    redacted of. The CLI runs the pack files in ``packs`` and states its own session ID, so a version pin
    (``model_versions``, ``model@version``) or a ``session_id`` is refused with :class:`ValidationError`, never dropped.

    With ``persistent`` (the default) a CLI is kept running between calls: it verifies its packs once, as it starts,
    then answers one line of its standard input after another, so a later call with the same flags (``models``,
    ``mode``, ``output_dir`` and ``output``) costs a line and an event. Calls at the same time each have a CLI of their
    own, and up to ``keep_warm`` of them wait between calls. A CLI is asked again only while what it read as it started
    is as it was (itself, its packs, its licence and receipt key, the environment, the current folder) and before its
    licence ends; otherwise a new one starts. A call that fails or times out ends its CLI, and the next call starts
    another. :meth:`close` (or leaving a ``with`` block, or :meth:`Client.close`) ends the CLIs; any still running when
    the backend is collected, or when Python exits, is ended then. ``persistent=False`` starts the CLI for every call,
    as every call does on Windows.
    """

    def __init__(
        self,
        *,
        packs: Sequence[str | Path] = (),
        mf_bin: str = "mf",
        license_path: str | Path | None = None,
        timeout: float = 300.0,
        persistent: bool = True,
        keep_warm: int = 4,
    ) -> None:
        if isinstance(keep_warm, bool) or not isinstance(keep_warm, int) or keep_warm < 1:
            raise ValidationError("keep_warm is how many CLIs may wait between calls: a whole number from 1.", code="invalid_request")
        self.packs = [Path(p) for p in packs]
        self.mf_bin = mf_bin
        self.license_path = Path(license_path) if license_path is not None else None
        self.timeout = timeout
        self.persistent = bool(persistent)
        self.keep_warm = keep_warm
        self._reset()

    def _reset(self) -> None:
        """No CLI kept: as built, as unpickled, and in a process forked since, where the CLIs are the parent's own."""
        self._lock = threading.Lock()
        self._idle: list[_Session] = []
        self._owner = os.getpid()
        self._closes = 0

    def __getstate__(self) -> dict[str, Any]:
        """A copy (pickled into another process, or ``copy.copy``) takes the settings, never the CLIs kept here."""
        state = dict(self.__dict__)
        for name in ("_lock", "_idle", "_owner", "_closes"):
            state.pop(name, None)
        return state

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.__dict__.update(state)
        self._reset()

    def _resolve_binary(self) -> str:
        candidate = Path(self.mf_bin)
        if candidate.is_file():
            return str(candidate)
        found = shutil.which(self.mf_bin)
        if found:
            return found
        raise LocalRuntimeError(
            f"Local CLI binary {self.mf_bin!r} was not found on PATH. "
            "Install the Milliframe CLI or switch to a self-hosted server via Client.from_local_server(...)."
        )

    def status(self) -> Status:
        """Ready only when :meth:`analyze` could run: the CLI is found and at least one pack file is given."""
        try:
            binary = self._resolve_binary()
            if not self.packs:
                raise LocalRuntimeError(_NO_PACKS)
        except LocalRuntimeError as err:
            return Status(
                status="unavailable",
                message=str(err),
                delivery_mode="local_nano",
                raw={"status": "unavailable", "message": str(err), "delivery_mode": "local_nano"},
            )
        return Status(
            status="ok",
            message=f"Local CLI ready ({binary}, {len(self.packs)} pack(s) configured).",
            delivery_mode="local_nano",
            raw={"status": "ok", "binary": binary, "packs": [str(p) for p in self.packs]},
        )

    def analyze(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        session_id: str | None,
    ) -> InferenceEvent:
        _refuse_untaken(model_versions, session_id)
        printed, _ = self._run(
            data=data,
            file_path=file_path,
            models=models,
            model_options=model_options,
            mode=mode,
            output=output,
            output_dir=output_dir,
            payload=False,
        )
        try:
            return InferenceEvent.from_dict(printed)
        except (KeyError, TypeError, ValueError) as err:
            raise LocalRuntimeError("The local CLI printed an event this SDK cannot read.") from err

    def analyze_payload(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        session_id: str | None,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """``mf analyze`` with an ``--out-dir`` of the run's own: the CLI writes a document pack's payload there, and
        nothing else."""
        _refuse_untaken(model_versions, session_id)
        return self._run(
            data=data,
            file_path=file_path,
            models=models,
            model_options=model_options,
            mode=mode,
            output="both",
            output_dir=None,
            payload=True,
        )

    def close(self) -> None:
        """End the CLIs kept running: those waiting now at once, and one running a call as that call returns. The
        backend stays usable: a later call starts the CLI again."""
        if self._owner != os.getpid():
            self._reset()
            return
        with self._lock:
            self._closes += 1
            idle, self._idle = self._idle, []
        _end_all(idle)

    def _command(self, binary: str, models: Sequence[str], mode: str, output: str, output_dir: Path | None) -> list[str]:
        command: list[str] = [binary, "analyze"]
        for pack in self.packs:
            command.extend(["--pack", str(pack)])
        if self.license_path is not None:
            command.extend(["--license", str(self.license_path)])
        if models:
            command.extend(["--models", ",".join(models)])
        if mode:
            command.extend(["--mode", mode])
        if output_dir is not None:
            command.extend(["--out-dir", str(output_dir), "--output", output])
        return command + ["--files-from", "-"]

    def _run(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        payload: bool,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """Run ``mf analyze`` over one file: the event as the CLI printed it and, with ``payload``, what it wrote into
        an ``--out-dir`` of the run's own."""
        binary = self._resolve_binary()
        if not self.packs:
            raise LocalRuntimeError(_NO_PACKS)
        problem = _unsendable(model_options, models) if model_options else None
        if problem is not None:
            raise ValidationError(problem, code="invalid_request")

        temp_file: Path | None = None
        try:
            if file_path is not None:
                target_path = file_path
            elif data is not None:
                with tempfile.NamedTemporaryFile(prefix="milliframe_", delete=False) as handle:
                    handle.write(data)
                    temp_file = Path(handle.name)
                target_path = temp_file
            else:
                raise LocalRuntimeError("Either a local file path or raw bytes must be provided.")
            line = _files_from_line(target_path, model_options)
            world = _world(binary, self.packs, self.license_path) if self.persistent and _KEPT_RUNNING else None
            flags: dict[str, Any] = {"models": models, "mode": mode, "output": output, "output_dir": output_dir, "payload": payload}
            if world is not None:
                return self._run_kept(binary, line, world, **flags)
            return self._run_once(binary, line, **flags)
        finally:
            if temp_file is not None:
                with contextlib.suppress(OSError):
                    temp_file.unlink()

    def _run_once(
        self, binary: str, line: bytes, *, models: list[str], mode: str, output: str, output_dir: Path | None, payload: bool
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """A CLI started for this one line, its standard input closed once the line is written."""
        with contextlib.ExitStack() as stack:
            if payload:
                output_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="milliframe_payload_")))
            timed_out = False
            try:
                completed = subprocess.run(
                    self._command(binary, models, mode, output, output_dir),
                    input=line,
                    capture_output=True,
                    timeout=self.timeout,
                    check=False,
                )
            except OSError as err:
                raise LocalRuntimeError(f"Failed to launch {binary!r}: {err}") from err
            except subprocess.TimeoutExpired:
                timed_out = True
            if timed_out:
                # Raised outside the handler, so the error neither chains nor keeps anything of the call.
                raise LocalRuntimeError(f"Local CLI timed out after {self.timeout}s.")
            if completed.returncode != 0:
                raise _refused(completed.stderr, completed.returncode, line)
            lines = [printed.strip() for printed in completed.stdout.splitlines() if printed.strip()]
            if not lines:
                raise LocalRuntimeError(_NO_EVENT)
            event = _event_of(lines[0])
            return event, (_handed_on(output_dir) if payload and output_dir is not None else None)

    def _run_kept(
        self,
        binary: str,
        line: bytes,
        world: tuple[Any, ...],
        *,
        models: list[str],
        mode: str,
        output: str,
        output_dir: Path | None,
        payload: bool,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """The line sent to a CLI kept running with this call's flags (one started for it where none waits), and the
        event it answers read back, within the call's timeout from now."""
        deadline = time.monotonic() + self.timeout
        delivered = "payload" if payload else None if output_dir is None else (os.fspath(output_dir), output)
        licence = None if self.license_path is None else str(self.license_path)
        key = (binary, tuple(str(pack) for pack in self.packs), licence, tuple(models), mode, delivered)
        session = self._checkout(key, world)
        while True:
            fresh = session is None
            if session is None:
                session = self._start(binary, key, world, models=models, mode=mode, output=output, output_dir=output_dir)
            try:
                heard, printed = session.ask(line, deadline)
            except BaseException:
                session.end(kill=True)
                raise
            if heard == "ended" and not fresh and (session.unsent or (session.status == 0 and not printed)):
                # A CLI kept from an earlier call ended before it took this line: the line goes to a new one, once.
                session.end()
                session = None
                continue
            break
        if heard == "late":
            session.end()
            raise LocalRuntimeError(self._late(session.answered))
        try:
            if heard == "ended" and session.status != 0:
                raise _refused(bytes(session.heard), session.status or 0, line)
            if not printed:
                raise LocalRuntimeError(_NO_EVENT)
            event = _event_of(printed)
            handed = session.collect() if payload else None
        except BaseException:
            session.end(kill=True)
            raise
        if heard == "ended":
            session.end()
        else:
            self._checkin(session)
        return event, handed

    def _late(self, answered: int) -> str:
        said = f"Local CLI timed out after {self.timeout}s."
        if not answered:
            said += (
                " It had answered no line yet. Kept running between calls, the CLI answers each line of its standard "
                "input as it comes, so a wrapper that reads all its input first never answers: pass persistent=False "
                "to close the input after one line."
            )
        return said

    def _start(
        self, binary: str, key: tuple[Any, ...], world: tuple[Any, ...], *, models: list[str], mode: str, output: str, output_dir: Path | None
    ) -> _Session:
        """A CLI started with this call's flags. One that hands a payload back writes it into a folder of its own."""
        payload = key[-1] == "payload"
        folder = tempfile.mkdtemp(prefix="milliframe_payload_") if payload else None
        if folder is not None:
            output, output_dir = "both", Path(folder)
        licence = self.license_path if self.license_path is not None else world[1].get(b"MF_LICENSE_PATH")
        try:
            return _Session(
                self._command(binary, models, mode, output, output_dir),
                key=key,
                world=world,
                folder=folder,
                ends=_licence_ends(licence),
                closes=self._closes,
            )
        except OSError as err:
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)
            raise LocalRuntimeError(f"Failed to launch {binary!r}: {err}") from err

    def _checkout(self, key: tuple[Any, ...], world: tuple[Any, ...]) -> _Session | None:
        """The CLI that waited last with this command line and world, taken for one call; None where none waits. Those
        that can no longer be asked (their world changed, or their licence ended) are ended."""
        if self._owner != os.getpid():
            self._reset()
        now = time.time()
        found: _Session | None = None
        with self._lock:
            stale = [session for session in self._idle if session.world != world or (session.ends is not None and now >= session.ends)]
            self._idle = [session for session in self._idle if session not in stale]
            for index in range(len(self._idle) - 1, -1, -1):
                if self._idle[index].key == key:
                    found = self._idle.pop(index)
                    break
        _end_all(stale)
        if found is not None and not found.waiting():
            found.end(kill=True)
            found = None
        return found

    def _checkin(self, session: _Session) -> None:
        """A CLI that answered its call waits for the next, the latest ``keep_warm`` kept; any other is ended."""
        ended = [session]
        if session.waiting():
            with self._lock:
                if session.closes == self._closes and self._owner == os.getpid():
                    self._idle.append(session)
                    surplus = max(len(self._idle) - self.keep_warm, 0)
                    ended, self._idle = self._idle[:surplus], self._idle[surplus:]
        _end_all(ended)
