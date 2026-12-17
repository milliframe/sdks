"""The Milliframe CLI kept running between calls (``SubprocessMfBackend``, ``persistent=True`` by default).

One CLI answers call after call, a line each. A call that fails, stalls or finds its CLI gone ends that CLI, and the next
call starts another. Calls at the same time each have a CLI of their own. A CLI is asked again only with the flags it
was started with, while what it read as it started is unchanged and before its licence ends. And nothing is left
running or open once the backend is closed, collected, or Python exits.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import pickle
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from milliframe import Client, LocalRuntimeError, SubprocessMfBackend, ValidationError
from milliframe import local as local_module
from test_local import _fake_local_event, _runs, _seen, _stand_in
from test_payload import ANSWERS, FIXTURES, _split

SRC = Path(__file__).resolve().parents[1] / "src"


def _session(data: bytes) -> str:
    """The session the stand-in names a run of these bytes after."""
    return "ses_" + hashlib.sha256(data).hexdigest()[:24]


def _reaped(pid: int) -> bool:
    """Whether a process ended and was waited for: neither running nor a zombie of this one, and gone."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    else:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def _licence(ends: int) -> bytes:
    """A licence as the CLI reads one (a compact token); it ends at ``ends``. Its signature is no concern of the SDK."""

    def part(value: dict[str, Any]) -> bytes:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")

    return part({"alg": "EdDSA", "kid": "lic-key-test"}) + b"." + part({"iat": ends - 86_400, "exp": ends}) + b".c2ln\n"


@unittest.skipIf(os.name != "posix", "a CLI is kept running where its pipes can be waited on (POSIX), and the stand-in is a script")
class KeptRunningTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="mfk"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.pack = self.folder / "doc-redact.mfpack"
        self.pack.write_bytes(b"pack")

    def backend(self, behaviour: str = "event", **settings: Any) -> tuple[SubprocessMfBackend, Path]:
        script, record = _stand_in(self.folder, behaviour, _fake_local_event("doc-redact"))
        backend = SubprocessMfBackend(packs=[self.pack], mf_bin=str(script), **settings)
        self.addCleanup(backend.close)
        return backend, record

    def client(self, behaviour: str = "event", **settings: Any) -> tuple[Client, Path]:
        backend, record = self.backend(behaviour, **settings)
        return Client(runtime="local_nano", local_backend=backend), record

    def test_one_cli_answers_call_after_call(self) -> None:
        """Twelve calls, one CLI started: it verified its packs once. Each call's options reach it on its own line,
        and each call has its own answer back."""
        client, record = self.client()
        sent: list[Any] = []
        for n in range(12):
            options = {"doc-redact": {"deny_terms": [f"Term {n}"], "regions": [{"page": n + 1}]}} if n % 3 else None
            data = f"%PDF-1.7 file {n}\n".encode()
            self.assertEqual(client.analyze(data, model="doc-redact", model_options=options).session_id, _session(data))
            sent.append(options)
        runs = _runs(record)
        self.assertEqual(len({run["pid"] for run in runs}), 1)
        self.assertEqual([run["model_options"] for run in runs], sent)
        seen = _seen(record)
        self.assertEqual(seen["stdin"].count("\n"), 12)
        self.assertEqual(seen["argv"][1:], ["analyze", "--pack", str(self.pack), "--models", "doc-redact", "--mode", "enforce", "--files-from", "-"])

    @unittest.skipUnless(ANSWERS, "the engine fixtures live beside the TypeScript SDK in the repository")
    def test_checks_keep_their_clis(self) -> None:
        """``audit_pdf`` and ``redact_pdf``, one after the other ten times each, through the engine's own answers: each
        answer held to its custody record, its input, its request and (for the PDF) its payload, every time; one CLI
        for each, kept between calls, and both ended with the block."""
        _, parts = _split("doc-redact")
        (self.folder / "redact-event.json").write_bytes(parts[0][1])
        (self.folder / "redacted.pdf").write_bytes(parts[1][1])
        (self.folder / "forensics-event.json").write_bytes((FIXTURES / ANSWERS["doc-forensics-json"]["body"]).read_bytes())
        log = self.folder / "runs.log"
        script = self.folder / "mf-fixtures"
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, shutil, sys\n"
            f"here, log = pathlib.Path({str(self.folder)!r}), {str(log)!r}\n"
            "args = sys.argv[1:]\n"
            "model = args[args.index('--models') + 1]\n"
            "out = pathlib.Path(args[args.index('--out-dir') + 1]) if '--out-dir' in args else None\n"
            "for raw in iter(sys.stdin.buffer.readline, b''):\n"
            "    asked = json.loads(raw)\n"
            "    with open(log, 'a', encoding='utf-8') as runs:\n"
            "        runs.write(json.dumps({'pid': os.getpid(), 'model': model}) + '\\n')\n"
            "    if model == 'doc-redact':\n"
            "        name = ''.join(c if c.isascii() and (c.isalnum() or c in '-._') else '_' for c in pathlib.Path(asked['file']).name)\n"
            "        shutil.copy(here / 'redacted.pdf', out / (name + '.redacted.pdf'))\n"
            "    event = (here / ('redact-event.json' if model == 'doc-redact' else 'forensics-event.json')).read_bytes()\n"
            "    sys.stdout.buffer.write(event.strip() + b'\\n')\n"
            "    sys.stdout.flush()\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        pdf = self.folder / "invoice.pdf"
        pdf.write_bytes((FIXTURES / ANSWERS["doc-redact"]["input"]).read_bytes())
        packs = [self.folder / "doc-forensics.mfpack", self.pack]
        packs[0].write_bytes(b"pack")
        with Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=packs, mf_bin=str(script))) as client:
            for _ in range(10):
                self.assertTrue(client.audit_pdf(pdf).event.ok)
                redacted = client.redact_pdf(pdf)
                assert redacted.payload is not None
                self.assertEqual(redacted.payload.data, parts[1][1])
        runs = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(runs), 20)
        clis = {model: {run["pid"] for run in runs if run["model"] == model} for model in ("doc-forensics", "doc-redact")}
        self.assertEqual({model: len(pids) for model, pids in clis.items()}, {"doc-forensics": 1, "doc-redact": 1})
        for pid in set().union(*clis.values()):
            self.assertTrue(_reaped(pid))

    def test_a_cli_that_fails_a_call_is_ended_and_the_next_call_starts_another(self) -> None:
        client, record = self.client()
        client.analyze(b"%PDF-1.7 one", model="doc-redact")
        with self.assertRaisesRegex(LocalRuntimeError, r"^Local CLI refused analysis: mf: the run broke off$"):
            client.analyze(b"%PDF-1.7 two", model="doc-redact", model_options={"doc-redact": {"then": "crash"}})
        broken = _runs(record)[-1]["pid"]
        self.assertTrue(_reaped(broken))
        self.assertEqual(client.analyze(b"%PDF-1.7 three", model="doc-redact").session_id, _session(b"%PDF-1.7 three"))
        self.assertNotEqual(_runs(record)[-1]["pid"], broken)
        # A refusal ends the CLI just the same: it ends its run on the first file it refuses.
        with self.assertRaisesRegex(LocalRuntimeError, "refused in test"):
            client.analyze(b"%PDF-1.7 four", model="doc-redact", mode="shadow")
        refusing = _seen(record)
        self.assertEqual(refusing["values"]["mode"], ["shadow"])
        self.assertTrue(_reaped(refusing["pid"]))

    def test_a_cli_that_ended_between_calls_is_replaced_unseen(self) -> None:
        backend, record = self.backend()
        client = Client(runtime="local_nano", local_backend=backend)

        def last() -> int:
            return int(_runs(record)[-1]["pid"])

        # It answered, then ended at once.
        client.analyze(b"%PDF-1.7 a", model="doc-redact", model_options={"doc-redact": {"then": "exit"}})
        gone = last()
        client.analyze(b"%PDF-1.7 b", model="doc-redact")
        self.assertNotEqual(last(), gone)
        # It was killed while it waited.
        killed = last()
        (session,) = backend._idle
        os.kill(killed, signal.SIGKILL)
        session.process.wait(10)
        client.analyze(b"%PDF-1.7 c", model="doc-redact")
        self.assertNotEqual(last(), killed)
        # Handed out before its end shows, the line it never took goes to a new CLI, once: whether the write finds no
        # reader (killed), or the CLI reads no more and ends cleanly after the line went into its pipe (leave).
        for then in (None, "leave"):
            with self.subTest(then=then):
                options = {"doc-redact": {"then": then}} if then else None
                client.analyze(b"%PDF-1.7 d", model="doc-redact", model_options=options)
                ended = last()
                (session,) = backend._idle
                if then is None:
                    os.kill(ended, signal.SIGKILL)
                    session.process.wait(10)
                with mock.patch.object(local_module._Session, "waiting", return_value=True):
                    data = f"%PDF-1.7 e {then}".encode()
                    self.assertEqual(client.analyze(data, model="doc-redact").session_id, _session(data))
                self.assertNotEqual(last(), ended)
                self.assertTrue(_reaped(ended))
        for pid in (gone, killed):
            self.assertTrue(_reaped(pid))

    def test_a_cli_that_stalls_is_killed_at_the_timeout(self) -> None:
        client, record = self.client(timeout=1.0)
        client.analyze(b"%PDF-1.7 warm", model="doc-redact")
        started = time.monotonic()
        with self.assertRaisesRegex(LocalRuntimeError, r"^Local CLI timed out after 1\.0s\.$") as caught:
            client.analyze(b"%PDF-1.7 stuck", model="doc-redact", model_options={"doc-redact": {"then": "stall", "deny_terms": ["Jane Roe"]}})
        self.assertLess(time.monotonic() - started, 30)
        # Nothing of the call is kept in the error: no cause, no context.
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)
        stalled = _runs(record)[-1]["pid"]
        self.assertTrue(_reaped(stalled))
        client.analyze(b"%PDF-1.7 after", model="doc-redact")
        self.assertNotEqual(_runs(record)[-1]["pid"], stalled)

    def test_a_cli_that_answers_no_first_line_is_said_to(self) -> None:
        # A wrapper that reads all its input before it runs the CLI never answers a line: the error says what to do.
        client, record = self.client(timeout=0.5)
        with self.assertRaisesRegex(LocalRuntimeError, r"timed out after 0\.5s\. It had answered no line yet\..*persistent=False"):
            client.analyze(b"%PDF-1.7", model="doc-redact", model_options={"doc-redact": {"then": "stall"}})
        self.assertTrue(_reaped(_runs(record)[-1]["pid"]))

    def test_a_cli_that_says_more_than_its_answer_is_not_asked_again(self) -> None:
        client, record = self.client()
        data = b"%PDF-1.7 twice"
        self.assertEqual(client.analyze(data, model="doc-redact", model_options={"doc-redact": {"then": "twice"}}).session_id, _session(data))
        talkative = _runs(record)[-1]["pid"]
        self.assertTrue(_reaped(talkative))
        client.analyze(b"%PDF-1.7 next", model="doc-redact")
        self.assertNotEqual(_runs(record)[-1]["pid"], talkative)

    def test_flags_a_cli_cannot_change_never_reach_another_cli(self) -> None:
        """``--models``, ``--mode``, ``--out-dir`` and ``--output`` hold for a CLI's whole run: each set of them has a CLI
        of its own, found again on the next call with the same set."""
        backend, record = self.backend("any-mode", keep_warm=6)
        client = Client(runtime="local_nano", local_backend=backend)
        out_a, out_b = self.folder / "a", self.folder / "b"
        calls: list[tuple[dict[str, Any], list[str]]] = [
            ({"model": "doc-redact"}, ["--models", "doc-redact", "--mode", "enforce"]),
            ({"model": "doc-redact", "mode": "shadow"}, ["--models", "doc-redact", "--mode", "shadow"]),
            ({"models": ["doc-redact", "doc-forensics"]}, ["--models", "doc-redact,doc-forensics", "--mode", "enforce"]),
            ({"model": "doc-redact", "output_dir": out_a}, ["--models", "doc-redact", "--mode", "enforce", "--out-dir", str(out_a), "--output", "both"]),
            ({"model": "doc-redact", "output_dir": out_a, "output": "json"}, ["--models", "doc-redact", "--mode", "enforce", "--out-dir", str(out_a), "--output", "json"]),
            ({"model": "doc-redact", "output_dir": out_b}, ["--models", "doc-redact", "--mode", "enforce", "--out-dir", str(out_b), "--output", "both"]),
        ]
        for round_ in range(2):
            for n, (flags, _) in enumerate(calls):
                data = f"%PDF-1.7 {round_} {n}".encode()
                event = client.analyze(data, **flags)
                self.assertEqual((event.session_id, event.mode), (_session(data), flags.get("mode", "enforce")))
        runs = _runs(record)
        expected = [["analyze", "--pack", str(self.pack), *flags, "--files-from", "-"] for _, flags in calls]
        self.assertEqual([run["argv"][1:] for run in runs], expected * 2)
        pids = [run["pid"] for run in runs]
        self.assertEqual(len(set(pids)), len(calls))
        self.assertEqual(pids[: len(calls)], pids[len(calls) :])

    def test_calls_at_the_same_time_each_have_a_cli(self) -> None:
        """Four calls that can each end only while all four run: four CLIs at once, no call waiting on another's. Each
        answer goes to its own caller, and only ``keep_warm`` of the CLIs wait afterwards."""
        backend, record = self.backend(keep_warm=2, timeout=60)
        client = Client(runtime="local_nano", local_backend=backend)
        answers: dict[int, tuple[str, str]] = {}
        errors: list[BaseException] = []

        def call(n: int, then: str | None) -> None:
            data = f"%PDF-1.7 at once {n}".encode()
            try:
                options = {"doc-redact": {"then": then}} if then else None
                answers[n] = (client.analyze(data, model="doc-redact", model_options=options).session_id, _session(data))
            except BaseException as err:  # noqa: BLE001 - a thread's error is the test's
                errors.append(err)

        threads = [threading.Thread(target=call, args=(n, "meet4")) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(90)
        self.assertEqual(errors, [])
        self.assertEqual(len(answers), 4)
        for got, own in answers.values():
            self.assertEqual(got, own)
        met = {run["pid"] for run in _runs(record)}
        self.assertEqual(len(met), 4)
        kept = {session.process.pid for session in backend._idle}
        self.assertEqual(len(kept), 2)
        self.assertTrue(kept < met)
        for pid in met - kept:
            self.assertTrue(_reaped(pid))
        # Eight threads, five calls each: every answer its caller's own, over the CLIs kept and any more needed.
        answers.clear()
        threads = [threading.Thread(target=lambda first=n: [call(first * 10 + k, None) for k in range(5)]) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(90)
        self.assertEqual(errors, [])
        self.assertEqual(len(answers), 40)
        for got, own in answers.values():
            self.assertEqual(got, own)
        self.assertLessEqual(len(backend._idle), 2)

    def test_a_cli_is_asked_again_only_while_what_it_read_is_unchanged(self) -> None:
        licence = self.folder / "licence.jwt"
        licence.write_bytes(_licence(int(time.time()) + 3600))
        key = self.folder / "receipt.pem"
        key.write_bytes(b"a key")
        other = self.folder / "elsewhere"
        other.mkdir()
        backend, record = self.backend(license_path=licence)
        client = Client(runtime="local_nano", local_backend=backend)
        here = os.getcwd()
        self.addCleanup(os.chdir, here)

        def pid_now() -> int:
            client.analyze(os.urandom(16), model="doc-redact")
            return int(_runs(record)[-1]["pid"])

        def environ(name: str, value: str) -> Callable[[], None]:
            def change() -> None:
                patcher = mock.patch.dict(os.environ, {name: value})
                patcher.start()
                self.addCleanup(patcher.stop)

            return change

        first = pid_now()
        self.assertEqual(pid_now(), first)
        script = Path(_seen(record)["argv"][0])
        changes: dict[str, Callable[[], None]] = {
            "a pack": lambda: self.pack.write_bytes(b"pack, rebuilt"),
            "the licence": lambda: licence.write_bytes(_licence(int(time.time()) + 7200)),
            "the CLI itself": lambda: os.utime(script, ns=(time.time_ns(), time.time_ns() + 1_000_000_000)),
            "the environment": environ("MF_ENGINE_BUNDLE", "milliframe-nano test"),
            "the receipt key named": environ("MF_RECEIPT_KEY_PATH", str(key)),
            "the receipt key": lambda: key.write_bytes(b"another key"),
            "the current folder": lambda: os.chdir(other),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                before = pid_now()
                change()
                after = pid_now()
                self.assertNotEqual(after, before)
                self.assertTrue(_reaped(before))
                self.assertEqual(pid_now(), after)

    def test_a_cli_is_not_asked_once_its_licence_ends(self) -> None:
        now = int(time.time())
        licence = self.folder / "licence.jwt"
        licence.write_bytes(_licence(now + 3600))
        client, record = self.client(license_path=licence)

        def pid_now() -> int:
            client.analyze(os.urandom(16), model="doc-redact")
            return int(_runs(record)[-1]["pid"])

        first = pid_now()
        self.assertEqual(pid_now(), first)
        # From the second the licence ends, a CLI started now would refuse to run: the one running is not asked again.
        with mock.patch.object(local_module.time, "time", return_value=float(now + 3600)):
            later = pid_now()
        self.assertNotEqual(later, first)
        self.assertTrue(_reaped(first))
        # A licence whose end cannot be read keeps no CLI past the call that started it.
        licence.write_bytes(b"not a licence\n")
        pids = [pid_now() for _ in range(3)]
        self.assertEqual(len(set(pids)), 3)
        for pid in pids:
            self.assertTrue(_reaped(pid))

    def test_a_payload_comes_back_from_a_folder_of_the_clis_own(self) -> None:
        backend, record = self.backend()
        asked: dict[str, Any] = {
            "file_path": None,
            "models": ["doc-redact"],
            "model_versions": None,
            "model_options": {"doc-redact": {"then": "payload"}},
            "mode": "enforce",
            "session_id": None,
        }
        for n in range(5):
            data = f"payload {n}".encode()
            event, handed = backend.analyze_payload(data=data, **asked)
            assert handed is not None
            self.assertEqual((event["session_id"], handed[1]), (_session(data), data[::-1]))
            self.assertTrue(handed[0].startswith("milliframe_") and handed[0].endswith(".handed.txt"))
        # A run that hands nothing on hands nothing back.
        self.assertIsNone(backend.analyze_payload(data=b"nothing", **{**asked, "model_options": None})[1])
        runs = _runs(record)
        self.assertEqual(len({run["pid"] for run in runs}), 1)
        argv = runs[0]["argv"]
        folder = Path(argv[argv.index("--out-dir") + 1])
        self.assertEqual(argv[argv.index("--output") + 1], "both")
        self.assertEqual(list(folder.iterdir()), [])
        backend.close()
        self.assertFalse(folder.exists())
        self.assertTrue(_reaped(runs[0]["pid"]))

    def test_close_ends_every_cli_and_the_backend_stays_usable(self) -> None:
        backend, record = self.backend("any-mode")
        with Client(runtime="local_nano", local_backend=backend) as client:
            client.analyze(b"%PDF-1.7 a", model="doc-redact")
            client.analyze(b"%PDF-1.7 b", model="doc-redact", mode="shadow")
        pids = {run["pid"] for run in _runs(record)}
        self.assertEqual(len(pids), 2)
        for pid in pids:
            self.assertTrue(_reaped(pid))
        # Usable after: a later call starts the CLI again.
        client.analyze(b"%PDF-1.7 c", model="doc-redact")
        again = _runs(record)[-1]["pid"]
        self.assertNotIn(again, pids)
        with backend:
            pass
        self.assertTrue(_reaped(again))
        # Closed while a call runs: that CLI ends as the call returns.
        running = threading.Thread(target=client.analyze, args=(b"%PDF-1.7 d",), kwargs={"model": "doc-redact", "model_options": {"doc-redact": {"then": "pause"}}})
        running.start()
        while not _runs(record) or _runs(record)[-1]["then"] != "pause":
            time.sleep(0.01)
        backend.close()
        running.join(30)
        self.assertEqual(backend._idle, [])
        self.assertTrue(_reaped(_runs(record)[-1]["pid"]))

    def test_from_env_closes_with_its_block(self) -> None:
        script, record = _stand_in(self.folder, "event", _fake_local_event("doc-redact"))
        environ = {"MILLIFRAME_CLI": str(script), "MILLIFRAME_PACKS": str(self.pack)}
        with Client.from_env(environ) as client:
            for _ in range(3):
                client.analyze(os.urandom(8), model="doc-redact")
        (pid,) = {run["pid"] for run in _runs(record)}
        self.assertTrue(_reaped(pid))

    def test_persistent_false_starts_the_cli_for_every_call(self) -> None:
        client, record = self.client(persistent=False)
        for n in range(3):
            client.analyze(f"%PDF-1.7 {n}".encode(), model="doc-redact")
            self.assertEqual(_seen(record)["stdin"].count("\n"), 1)
        pids = [run["pid"] for run in _runs(record)]
        self.assertEqual(len(set(pids)), 3)
        for pid in pids:
            self.assertTrue(_reaped(pid))

    def test_a_copy_takes_the_settings_and_none_of_the_clis(self) -> None:
        backend, record = self.backend(timeout=33.0, keep_warm=3)
        client = Client(runtime="local_nano", local_backend=backend)
        client.analyze(b"%PDF-1.7 a", model="doc-redact")
        own = _runs(record)[-1]["pid"]
        for twin in (pickle.loads(pickle.dumps(backend)), copy.copy(backend), copy.deepcopy(backend)):
            with self.subTest(copy=twin):
                self.assertEqual((twin.packs, twin.mf_bin, twin.timeout, twin.persistent, twin.keep_warm), (backend.packs, backend.mf_bin, 33.0, True, 3))
                with Client(runtime="local_nano", local_backend=twin) as other:
                    other.analyze(b"%PDF-1.7 b", model="doc-redact")
                theirs = _runs(record)[-1]["pid"]
                self.assertNotEqual(theirs, own)
                self.assertTrue(_reaped(theirs))
                client.analyze(b"%PDF-1.7 c", model="doc-redact")
                self.assertEqual(_runs(record)[-1]["pid"], own)

    def test_keep_warm_is_a_whole_number_from_one(self) -> None:
        for wrong in (0, -1, True, 2.5, "4"):
            with self.subTest(keep_warm=wrong):
                with self.assertRaisesRegex(ValidationError, "keep_warm"):
                    SubprocessMfBackend(packs=[self.pack], keep_warm=wrong)  # type: ignore[arg-type]

    def _python(self, program: str, *args: str) -> subprocess.CompletedProcess[str]:
        """``program`` run by a Python of its own that turns every ResourceWarning into an error (and shows any
        exception it ignores), in development mode."""
        environ = {**os.environ, "PYTHONPATH": str(SRC)}
        command = [sys.executable, "-X", "dev", "-W", "error::ResourceWarning", "-c", program, *args]
        return subprocess.run(command, capture_output=True, text=True, timeout=180, env=environ, check=False)

    def test_nothing_is_left_running_or_open(self) -> None:
        """Closed by its block, collected, or held until Python exits: every CLI ended and waited for, every pipe and
        folder released, and no ResourceWarning, through crashes, stalls, payloads and calls at once."""
        script, record = _stand_in(self.folder, "linger", _fake_local_event("doc-redact"))
        program = r"""
import gc, json, os, sys, threading
from milliframe import Client, LocalRuntimeError, SubprocessMfBackend

pack, script, record = sys.argv[1:4]
PDF = b"%PDF-1.7 "

def opened():
    return sorted(os.listdir("/dev/fd"))

def pids():
    with open(record + ".log", encoding="utf-8") as log:
        return sorted({json.loads(line)["pid"] for line in log})

def unreaped():
    left = []
    for pid in pids():
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            continue
        left.append(pid)
    return left

def then(word):
    return {"doc-redact": {"then": word}}

before = opened()
said = {}
with Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack], mf_bin=script, timeout=120)) as client:
    for n in range(3):
        client.analyze(PDF + b"a" + bytes([48 + n]), model="doc-redact")
    try:
        client.analyze(PDF + b"crash", model="doc-redact", model_options=then("crash"))
    except LocalRuntimeError:
        pass
    with Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack], mf_bin=script, timeout=1)) as quick:
        try:
            quick.analyze(PDF + b"stall", model="doc-redact", model_options=then("stall"))
        except LocalRuntimeError:
            pass
    client.analyze(PDF + b"shadow", model="doc-redact", mode="shadow")
    client.local_backend.analyze_payload(data=b"payload", file_path=None, models=["doc-redact"], model_versions=None,
                                         model_options=then("payload"), mode="enforce", session_id=None)
    calls = [threading.Thread(target=client.analyze, args=(PDF + b"meet" + bytes([48 + n]),),
                              kwargs={"model": "doc-redact", "model_options": then("meet3")}) for n in range(3)]
    for call in calls:
        call.start()
    for call in calls:
        call.join()
said["closed"] = [opened() == before, unreaped()]

backend = SubprocessMfBackend(packs=[pack], mf_bin=script)
Client(runtime="local_nano", local_backend=backend).analyze(PDF + b"dropped", model="doc-redact")
del backend
gc.collect()
said["collected"] = [opened() == before, unreaped()]

kept = SubprocessMfBackend(packs=[pack], mf_bin=script)
Client(runtime="local_nano", local_backend=kept).analyze(PDF + b"kept", model="doc-redact")
said["pids"] = pids()
print(json.dumps(said), flush=True)
"""
        completed = self._python(program, str(self.pack), str(script), str(record))
        self.assertEqual(completed.stderr, "")
        self.assertEqual(completed.returncode, 0)
        said = json.loads(completed.stdout)
        self.assertEqual(said["closed"], [True, []])
        self.assertEqual(said["collected"], [True, []])
        # Twelve runs over nine CLIs: three calls and a crash on one; a stall on another; shadow; the payload's; three
        # at once; the dropped backend's; and the one Python's exit ended.
        self.assertEqual(len(said["pids"]), 9)
        for pid in said["pids"]:
            # Each CLI that reached the end of its input ended there, before Python did: Python waited for it.
            if pid not in {run["pid"] for run in _runs(record) if run["then"] in ("crash", "stall")}:
                self.assertTrue(Path(f"{record}.done.{pid}").exists(), pid)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_a_forked_process_never_asks_its_parents_cli(self) -> None:
        """A process forked from one with a CLI waiting starts its own; the parent's goes on answering the parent."""
        script, record = _stand_in(self.folder, "event", _fake_local_event("doc-redact"))
        program = r"""
import json, os, sys
from milliframe import Client, SubprocessMfBackend

pack, script = sys.argv[1:3]
client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack], mf_bin=script))
client.analyze(b"%PDF-1.7 parent", model="doc-redact")
read, write = os.pipe()
child = os.fork()
if child == 0:
    os.close(read)
    try:
        said = {"session": client.analyze(b"%PDF-1.7 child", model="doc-redact").session_id}
        client.close()
    except BaseException as err:
        said = {"error": repr(err)}
    os.write(write, json.dumps(said).encode())
    os._exit(0)
os.close(write)
with os.fdopen(read, "rb") as heard:
    said = json.loads(heard.read())
os.waitpid(child, 0)
said["again"] = client.analyze(b"%PDF-1.7 parent again", model="doc-redact").session_id
client.close()
print(json.dumps(said), flush=True)
"""
        completed = self._python(program, str(self.pack), str(script))
        self.assertEqual((completed.stderr, completed.returncode), ("", 0))
        said = json.loads(completed.stdout)
        self.assertEqual(said, {"session": _session(b"%PDF-1.7 child"), "again": _session(b"%PDF-1.7 parent again")})
        runs = _runs(record)
        self.assertEqual([run["session_id"] for run in runs], [_session(b"%PDF-1.7 " + name) for name in (b"parent", b"child", b"parent again")])
        self.assertEqual(runs[0]["pid"], runs[2]["pid"])
        self.assertNotEqual(runs[1]["pid"], runs[0]["pid"])


class ClosingTest(unittest.TestCase):
    def test_a_client_closes_whatever_backend_it_has(self) -> None:
        class Own(local_module.LocalNanoBackend):
            pass

        class Ducked:
            """A backend that keeps nothing and says nothing of closing."""

        closed: list[str] = []

        class Keeping(local_module.LocalNanoBackend):
            def close(self) -> None:
                closed.append("closed")

        for backend in (None, Own(), Ducked(), Keeping()):
            with self.subTest(backend=type(backend).__name__):
                with Client(runtime="local_nano", local_backend=backend) as client:  # type: ignore[arg-type]
                    pass
                client.close()
        self.assertEqual(closed, ["closed", "closed"])
        with Own() as own:
            self.assertIsInstance(own, Own)
        Client(api_key="mf_key").close()

    def test_standard_error_is_kept_in_whole_lines_within_its_bound(self) -> None:
        """What an error quotes of a CLI's standard error is its latest lines, each whole: a line too long to keep is
        dropped entirely, never kept in part, so that the line sent can always be found in it and left out."""
        session = local_module._Session.__new__(local_module._Session)
        session.heard, session._mid_line = bytearray(), False
        bound = local_module._HEARD_BYTES
        for n in range(3000):
            session._hear(b"mf: line %d\n" % n)
        self.assertLessEqual(len(session.heard), bound)
        self.assertTrue(bytes(session.heard).startswith(b"mf: line "))
        self.assertTrue(bytes(session.heard).endswith(b"mf: line 2999\n"))
        giant = b"mf: " + b"x" * (bound * 2) + b" the line sent\n"
        for start in range(0, len(giant), 4096):
            session._hear(giant[start : start + 4096])
        session._hear(b"mf: after it\n")
        self.assertEqual(bytes(session.heard).count(b"x"), 0)
        self.assertNotIn(b"the line sent", bytes(session.heard))
        self.assertTrue(bytes(session.heard).endswith(b"mf: after it\n"))
        for line in bytes(session.heard).splitlines():
            self.assertTrue(line.startswith(b"mf: "), line[:20])


if __name__ == "__main__":
    unittest.main()
