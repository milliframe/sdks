"""Local runtimes for ``Client(runtime="local_nano")``: the Milliframe CLI (:class:`SubprocessMfBackend`), and the
interface a runtime of your own implements (:class:`LocalNanoBackend`)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from .errors import LocalRuntimeError, ValidationError
from .types import InferenceEvent, Status

#: What stands in an error for the line the CLI was given on standard input, should it repeat it: the line holds the
#: options, doc-redact's terms among them.
_LINE_SENT = "<the line sent on standard input>"

#: The largest integer the CLI reads, either way. It refuses a larger one and quotes its digits in the refusal.
_LARGEST_INT = (1 << 63) - 1

#: How a CLI from before ``--files-from -`` refuses it: it looks for a file named ``-``.
_DASH_AS_FILE = re.compile(r"^(?:mf: )?-: ", re.M)

_NO_PACKS = "SubprocessMfBackend requires at least one verified pack path via packs=[...]."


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


class LocalNanoBackend:
    """What ``Client(runtime="local_nano", local_backend=...)`` runs files through.

    :class:`SubprocessMfBackend` is the one Milliframe ships: the Milliframe CLI on this machine. Subclass this to run
    files through a runtime of your own (a test double, say): implement :meth:`analyze`, and :meth:`analyze_payload`
    where it hands a payload back. The client holds every event a backend returns to what it says and, where it
    carries a receipt, to that receipt and the input. ``models`` are the packs a call names, in order: empty where it
    names none, and the runtime then runs every pack it is given, as the CLI and a server do. No pack is chosen for it.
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


class SubprocessMfBackend(LocalNanoBackend):
    """Local backend delegating offline analysis to the ``mf`` CLI binary.

    The file and its ``model_options`` reach the CLI on its standard input (``mf analyze --files-from -``), never on its
    command line: other users of the machine can read a command line, and doc-redact's options name what a document is
    redacted of. The CLI runs the pack files in ``packs`` and states its own session ID, so a version pin
    (``model_versions``, ``model@version``) or a ``session_id`` is refused with :class:`ValidationError`, never dropped.
    """

    def __init__(
        self,
        *,
        packs: Sequence[str | Path] = (),
        mf_bin: str = "mf",
        license_path: str | Path | None = None,
        timeout: float = 300.0,
    ) -> None:
        self.packs = [Path(p) for p in packs]
        self.mf_bin = mf_bin
        self.license_path = Path(license_path) if license_path is not None else None
        self.timeout = timeout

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
        printed = self._run(
            data=data,
            file_path=file_path,
            models=models,
            model_options=model_options,
            mode=mode,
            output=output,
            output_dir=output_dir,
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
        """``mf analyze`` with a fresh ``--out-dir``: the CLI writes a document pack's payload there, and nothing else."""
        _refuse_untaken(model_versions, session_id)
        with tempfile.TemporaryDirectory(prefix="milliframe_payload_") as folder:
            out_dir = Path(folder)
            event = self._run(
                data=data,
                file_path=file_path,
                models=models,
                model_options=model_options,
                mode=mode,
                output="both",
                output_dir=out_dir,
            )
            written = sorted(path for path in out_dir.iterdir())
            if len(written) > 1:
                raise LocalRuntimeError(
                    f"The local CLI wrote {len(written)} files ({', '.join(path.name for path in written)}); a run hands on one payload."
                )
            if not written or not written[0].is_file():
                return event, None
            return event, (written[0].name, written[0].read_bytes())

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
    ) -> dict[str, Any]:
        """Run ``mf analyze`` once and return the event it printed, as it printed it."""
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

            cmd: list[str] = [binary, "analyze"]
            for pack in self.packs:
                cmd.extend(["--pack", str(pack)])
            if self.license_path is not None:
                cmd.extend(["--license", str(self.license_path)])
            if models:
                cmd.extend(["--models", ",".join(models)])
            if mode:
                cmd.extend(["--mode", mode])
            if output_dir is not None:
                cmd.extend(["--out-dir", str(output_dir), "--output", output])
            cmd.extend(["--files-from", "-"])

            timed_out = False
            try:
                completed = subprocess.run(
                    cmd,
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
                said, repeated = _unrepeated(completed.stderr.decode("utf-8", "replace"), line)
                stderr = said.strip() or f"exit status {completed.returncode}"
                if repeated:
                    stderr += (
                        " (that line named the file and held its options: a CLI that takes it for a file's name reads no "
                        "options on standard input. Update the Milliframe CLI.)"
                    )
                elif _DASH_AS_FILE.search(said):
                    stderr += " (a CLI that looks for a file named - reads no files on standard input. Update the Milliframe CLI.)"
                raise LocalRuntimeError(f"Local CLI refused analysis: {stderr}")

            # Read as bytes: the CLI writes UTF-8, whatever the locale says.
            lines = [printed.strip() for printed in completed.stdout.splitlines() if printed.strip()]
            if not lines:
                raise LocalRuntimeError(
                    "Local CLI exited cleanly but emitted no JSON event. It reads its file on standard input, so whatever "
                    "runs it must pass that on (docker run -i, for one)."
                )
            try:
                payload = json.loads(lines[0])
            except ValueError as err:
                raise LocalRuntimeError("Local CLI emitted invalid JSON on stdout.") from err
            if not isinstance(payload, dict):
                raise LocalRuntimeError("Local CLI emitted a non-object JSON payload.")
            return payload
        finally:
            if temp_file is not None:
                try:
                    temp_file.unlink()
                except OSError:
                    pass
