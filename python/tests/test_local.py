"""Tests for local runtimes: the Milliframe CLI (SubprocessMfBackend) and a runtime of your own (LocalNanoBackend)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from typing import Any

from milliframe import (
    Client,
    InferenceEvent,
    LocalNanoBackend,
    LocalRuntimeError,
    SubprocessMfBackend,
    ValidationError,
    VerificationError,
)


#: The body of a stand-in ``mf``. It reads its arguments and standard input as ``mf analyze`` does: ``--name value`` or
#: ``--name=value``, a file's name for every other argument and none beside ``--files-from -``; one file a line of
#: standard input, each answered as it comes (the event printed and flushed before the next line is read), trimmed of
#: white space as Unicode counts it; a line that opens with a brace a JSON object of ``file`` and ``model_options``,
#: read as strictly as the CLI reads JSON (no NaN or infinity, an integer of at most 20 characters within 2^63 - 1
#: either way, no lone surrogate, no repeated key, at most 64 levels). It writes down all it was given in ``RECORD``
#: (its command line, its environment, its process ID, the bytes on its standard input so far, the files asked so far)
#: and each run in ``RECORD.log``, and then does what ``BEHAVIOUR`` says: ``event`` prints ``EVENT`` (``any-mode`` too,
#: and runs ``--mode shadow`` as well; so does ``linger``, which, at the end of its input, ends a moment later and
#: leaves ``RECORD.done.<pid>``), its session named after the file's bytes where it can read them; ``repeat`` and
#: ``repeat-quoted`` refuse as a CLI from before a line could carry options does, the whole line taken for a file's
#: name; ``dash`` refuses as a CLI from before ``--files-from -`` does, looking for a file named ``-``;
#: ``refuse-unread`` refuses before it reads its standard input. Options that hold ``then`` (under any pack) end one
#: run otherwise: ``crash`` ends the CLI before it answers, ``stall`` never answers, ``pause`` answers after a moment,
#: ``exit`` answers and ends the CLI, ``leave`` answers and ends it a moment later without reading another line,
#: ``twice`` answers twice, ``meetN`` answers once N runs wait at the same time (each
#: in a CLI of its own), and ``payload`` writes the file's bytes, reversed, into ``--out-dir`` as a pack's payload.
_STAND_IN_BODY = r'''
import hashlib, json, math, os, sys, time

WHITE = "".join(map(chr, [*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000]))
STATE = {"argv": sys.argv, "environ": dict(os.environ), "pid": os.getpid()}

def refuse(problem, code=2):
    sys.stderr.write("mf: " + problem + "\n")
    sys.exit(code)

def note(**more):
    STATE.update(more)
    written = RECORD + "." + str(os.getpid())
    with open(written, "w", encoding="utf-8") as out:
        json.dump(STATE, out)
    os.replace(written, RECORD)

def log(**run):
    handle = os.open(RECORD + ".log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(handle, (json.dumps({"pid": os.getpid(), "argv": sys.argv, **run}) + "\n").encode("utf-8"))
    finally:
        os.close(handle)

def meet(count):
    folder = RECORD + ".meet"
    os.makedirs(folder, exist_ok=True)
    open(os.path.join(folder, str(os.getpid())), "w").close()
    while len(os.listdir(folder)) < count:
        time.sleep(0.01)

def integer(text):
    if len(text) > 20 or abs(int(text)) >= 1 << 63:
        refuse("the integer is larger than any count or size", 1)
    return int(text)

def number(text):
    if not math.isfinite(float(text)):
        refuse("the number is too large for a float", 1)
    return float(text)

def members(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        refuse("duplicate key", 1)
    return dict(pairs)

def levels(value):
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return (1 if isinstance(value, (dict, list)) else 0) + max(map(levels, inner), default=0)

def lone(value):
    if isinstance(value, str):
        return any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    if isinstance(value, dict):
        return any(lone(key) or lone(inner) for key, inner in value.items())
    return isinstance(value, list) and any(map(lone, value))

def strict(text):
    value = json.loads(text, parse_int=integer, parse_float=number, parse_constant=lambda name: refuse("not JSON", 1), object_pairs_hook=members)
    if levels(value) > 64:
        refuse("nested deeper than 64 levels", 1)
    if lone(value):
        refuse("a lone surrogate escape has no character", 1)
    return value

def run(file, options):
    then = next((own["then"] for own in (options or {}).values() if isinstance(own, dict) and "then" in own), None)
    event = dict(EVENT, mode=(values.get("mode") or ["enforce"])[-1])
    try:
        with open(file, "rb") as source:
            data = source.read()
        event["session_id"] = "ses_" + hashlib.sha256(data).hexdigest()[:24]
    except OSError:
        data = None
    log(file=file, model_options=options, then=then, session_id=event.get("session_id"))
    if then == "crash":
        sys.stderr.write("mf: the run broke off\n")
        sys.stderr.flush()
        os._exit(70)
    if then == "stall":
        time.sleep(3600)
    if then == "pause":
        time.sleep(0.3)
    if isinstance(then, str) and then.startswith("meet"):
        meet(int(then[4:]))
    if then == "payload" and data is not None and values.get("out-dir") and values.get("output", ["both"])[-1] != "json":
        stem = "".join(c if c.isascii() and (c.isalnum() or c in "-._") else "_" for c in os.path.basename(file))
        with open(os.path.join(values["out-dir"][-1], stem + ".handed.txt"), "wb") as out:
            out.write(data[::-1])
    for _ in range(2 if then == "twice" else 1):
        sys.stdout.write(json.dumps(event) + "\n")
        sys.stdout.flush()
    if then == "exit":
        os._exit(0)
    if then == "leave":
        time.sleep(1.0)
        os._exit(0)

def finish():
    if BEHAVIOUR == "linger":
        time.sleep(0.2)
        open(RECORD + ".done." + str(os.getpid()), "w").close()

if BEHAVIOUR == "refuse-unread":
    note()
    refuse("the licence has expired")
if sys.argv[1:2] != ["analyze"]:
    refuse("no command")
valued = ("pack", "license", "models", "model-options", "mode", "delivery-mode", "out", "files-from", "out-dir", "output")
args, values, names, index = sys.argv[2:], {}, [], 0
while index < len(args):
    argument = args[index]
    index += 1
    if not argument.startswith("--"):
        names.append(argument)
        continue
    if argument == "--":
        names.extend(args[index:])
        break
    name, given, inline = argument[2:].partition("=")
    if name not in valued:
        refuse("no option --" + name)
    if not given:
        if index == len(args):
            refuse("--" + name + " needs a value")
        inline = args[index]
        index += 1
    values.setdefault(name, []).append(inline)
streamed = values.get("files-from") == ["-"]
if streamed and BEHAVIOUR == "dash":
    note()
    refuse("-: No such file or directory (os error 2)", 1)
if streamed and names:
    refuse("--files-from - takes every file name from standard input")
seen, asked = "", []
note(stdin=seen, values=values, asked=asked)
lines = iter(sys.stdin.buffer.readline, b"") if streamed else (name.encode("utf-8") + b"\n" for name in names)
for raw in lines:
    if streamed:
        seen += raw.decode("latin-1")
    line = raw.decode("utf-8").removesuffix("\n").removesuffix("\r").strip(WHITE)
    if not line:
        continue
    if BEHAVIOUR == "repeat":
        refuse(line + ": No such file or directory (os error 2)", 1)
    if BEHAVIOUR == "repeat-quoted":
        refuse("cannot read " + json.dumps(line), 1)
    if line.startswith("{"):
        own = strict(line)
        if not isinstance(own, dict) or not isinstance(own.get("file"), str) or set(own) - {"file", "model_options"}:
            refuse("a JSON line of --files-from has \"file\" and \"model_options\"")
        file, options = own["file"], own.get("model_options")
    else:
        file, options = line, None
    asked.append({"file": file, "model_options": options})
    note(stdin=seen, values=values, asked=asked)
    if values.get("mode") == ["shadow"] and BEHAVIOUR not in ("any-mode", "linger"):
        refuse("refused in test", 1)
    run(file, options)
finish()
'''


def _stand_in(folder: Path, behaviour: str = "event", event: dict[str, Any] | None = None) -> tuple[Path, Path]:
    """A stand-in ``mf`` in ``folder`` (see ``_STAND_IN_BODY``), and the file it writes down what it was given in."""
    script = folder / f"mf-{behaviour}"
    record = folder / f"mf-{behaviour}.json"
    script.write_text(
        f"#!{sys.executable}\n"
        f"RECORD, BEHAVIOUR, EVENT = {str(record)!r}, {behaviour!r}, {(event or _fake_local_event('doc-redact'))!r}\n"
        + _STAND_IN_BODY,
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, record


def _seen(record: Path) -> dict[str, Any]:
    """What the stand-in started last was given, the lines it read so far among it."""
    seen: dict[str, Any] = json.loads(record.read_text(encoding="utf-8"))
    return seen


def _runs(record: Path) -> list[dict[str, Any]]:
    """Every run of every stand-in written down beside ``record``, in order: its process ID, command line and file."""
    log = Path(f"{record}.log")
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _fake_local_event(model_id: str = "pii-video") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "session_id": "sess_local_001",
        "delivery_mode": "local_nano",
        "mode": "enforce",
        "runtime_ms": 12.5,
        "engine_bundle": "milliframe-nano 0.1.0",
        "engine_bundle_hash": "sha256:" + "4" * 64,
        "model_versions": {model_id: "2027.01"},
        "unavailable_modalities": [],
        "models": {model_id: {"detections": 2}},
        "ok": True,
        "fused_verdict": "ok",
        "reason_codes": [],
    }


class LocalNanoTest(unittest.TestCase):
    def test_an_event_the_sdk_cannot_read_is_a_local_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub, _ = _stand_in(tmp, event={"schema_version": "1.0.0"})
            pack_file = tmp / "doc-forensics.pack"
            pack_file.write_bytes(b"pack")
            client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub)))
            with self.assertRaisesRegex(LocalRuntimeError, "printed an event this SDK cannot read"):
                client.analyze(b"%PDF-1.7", model="doc-forensics")

    def test_a_runtime_of_your_own_gets_the_call_as_made(self) -> None:
        """A LocalNanoBackend of your own is handed every option of the call, a pin and a session included (it may
        honour them; the CLI refuses both), and what it returns is held to what it says."""
        calls: list[dict[str, Any]] = []

        class Own(LocalNanoBackend):
            answer: dict[str, Any] = _fake_local_event("pii-video")

            def analyze(self, **request: Any) -> InferenceEvent:
                calls.append(request)
                return InferenceEvent.from_dict(self.answer)

        client = Client(runtime="local_nano", local_backend=Own())
        self.assertTrue(client.status().open)
        self.assertEqual(client.health(), {"status": "ok", "delivery_mode": "local_nano"})
        with tempfile.TemporaryDirectory() as folder:
            event = client.analyze(b"frame-bytes", model="pii-video@2027.01", mode="shadow", session_id="sess_own_1", output_dir=folder)
            self.assertTrue(event.ok)
            self.assertEqual(
                calls[-1],
                {
                    "data": b"frame-bytes",
                    "file_path": None,
                    "models": ["pii-video"],
                    "model_versions": {"pii-video": "2027.01"},
                    "model_options": None,
                    "mode": "shadow",
                    "output": "both",
                    "output_dir": Path(folder),
                    "session_id": "sess_own_1",
                },
            )
        # With no folder to write into, what the run delivers is the event alone: output json.
        client.analyze(b"frame-bytes", model="pii-video")
        self.assertEqual((calls[-1]["output"], calls[-1]["output_dir"]), ("json", None))
        # An event that contradicts itself is refused, wherever it came from.
        Own.answer = {**_fake_local_event("pii-video"), "ok": False}
        with self.assertRaisesRegex(VerificationError, "contradicts itself"):
            client.analyze(b"frame-bytes", model="pii-video")

    def test_a_local_client_with_no_runtime_says_so(self) -> None:
        """No runtime is made up for a local client: it says what to pass, and runs nothing."""
        client = Client(runtime="local_nano")
        self.assertIsNone(client.local_backend)
        state = client.status()
        self.assertFalse(state.open)
        self.assertEqual((state.status, state.delivery_mode), ("unavailable", "local_nano"))
        self.assertIn("local_backend=SubprocessMfBackend(packs=[...])", state.message)
        self.assertEqual(client.health(), {"status": "unavailable", "delivery_mode": "local_nano"})
        with self.assertRaisesRegex(LocalRuntimeError, "none is configured"):
            client.analyze(b"%PDF-1.7", model="doc-forensics")

    def test_a_local_runtime_belongs_to_a_local_client(self) -> None:
        backend = SubprocessMfBackend(packs=["doc-forensics.mfpack"])
        for runtime in ("cloud", "self_hosted"):
            with self.subTest(runtime=runtime):
                with self.assertRaisesRegex(ValidationError, "local_backend is what a local client"):
                    Client(api_key="mf_key", runtime=runtime, local_backend=backend)

    def test_subprocess_mf_backend_missing_binary_and_execution(self) -> None:
        missing = SubprocessMfBackend(mf_bin="definitely-missing-milliframe-cli-binary")
        client_missing = Client(runtime="local_nano", local_backend=missing)
        self.assertFalse(client_missing.status().open)
        with self.assertRaisesRegex(LocalRuntimeError, "was not found"):
            client_missing.analyze(b"data", model="doc-forensics")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub, record = _stand_in(tmp, event=_fake_local_event("doc-forensics"))
            pack_file = tmp / "doc-forensics.pack"
            pack_file.write_bytes(b"pack")

            backend = SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub))
            client = Client(runtime="local_nano", local_backend=backend)
            self.assertTrue(client.status().open)

            event = client.analyze(
                b"%PDF-1.7 raw bytes",
                model="doc-forensics",
                model_options={"doc-forensics": {"evidence_text": True}},
            )
            assert isinstance(event, InferenceEvent)
            self.assertEqual(event.model_versions["doc-forensics"], "2027.01")

            seen = _seen(record)
            self.assertEqual(
                seen["argv"][1:],
                ["analyze", "--pack", str(pack_file), "--models", "doc-forensics", "--mode", "enforce", "--files-from", "-"],
            )
            self.assertEqual(len(seen["asked"]), 1)
            self.assertEqual(seen["asked"][0]["model_options"], {"doc-forensics": {"evidence_text": True}})
            # Temp file created for raw bytes should have been cleaned up.
            self.assertTrue(Path(seen["asked"][0]["file"]).name.startswith("milliframe_"))
            self.assertFalse(Path(seen["asked"][0]["file"]).exists())

            # Non-zero CLI exit raises LocalRuntimeError with stderr.
            with self.assertRaisesRegex(LocalRuntimeError, "refused in test"):
                client.analyze(b"%PDF-1.7", model="doc-forensics", mode="shadow")

    def test_a_timed_out_cli_leaves_the_call_out_of_the_error(self) -> None:
        # The options go on standard input, never the command line; the error keeps nothing of the call all the same (no
        # cause, no context), so no traceback of it shows a term.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub = tmp / "slow_mf.py"
            stub.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(5)\n", encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
            pack_file = tmp / "doc-redact.pack"
            pack_file.write_bytes(b"pack")
            client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub), timeout=0.3))
            with self.assertRaisesRegex(LocalRuntimeError, "timed out") as caught:
                client.analyze(b"%PDF-1.7", model="doc-redact", model_options={"doc-redact": {"deny_terms": ["Jane Roe"]}})
            error = caught.exception
            self.assertIsNone(error.__cause__)
            self.assertIsNone(error.__context__)
            self.assertNotIn("Jane Roe", "".join(traceback.format_exception(type(error), error, error.__traceback__)))

    def test_local_nano_rejects_remote_uri(self) -> None:
        # An argument the runtime does not take is a ValidationError, as on a self-hosted server: said before the
        # missing runtime is.
        client = Client(runtime="local_nano")
        with self.assertRaisesRegex(ValidationError, "source_uri"):
            client.analyze(source_uri="https://example.com/clip.mp4", model="pii-video")

    def test_the_cli_is_ready_only_with_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stub, _ = _stand_in(Path(tmpdir))
            state = SubprocessMfBackend(mf_bin=str(stub)).status()
            self.assertFalse(state.open)
            self.assertIn("packs=[...]", state.message)
            self.assertTrue(SubprocessMfBackend(packs=["doc-forensics.mfpack"], mf_bin=str(stub)).status().open)

    def test_the_cli_refuses_what_it_cannot_take(self) -> None:
        """The CLI runs the pack files it is given and names each session after its file: a pin or a session ID would be
        dropped, so each is refused before the CLI starts."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub, record = _stand_in(tmp)
            pack_file = tmp / "doc-redact.mfpack"
            pack_file.write_bytes(b"pack")
            client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub)))
            refused = (
                ({"model": "doc-redact@2026.12"}, "version pin \\(doc-redact@2026.12\\)"),
                ({"model": "doc-redact", "model_versions": {"doc-redact": "latest-stable"}}, "version pin"),
                ({"model": "doc-redact", "session_id": "sess_0001"}, "takes no session_id"),
            )
            for asked, words in refused:
                for payload in (False, True):
                    with self.subTest(asked=asked, payload=payload):
                        with self.assertRaisesRegex(ValidationError, words):
                            client.analyze(b"%PDF-1.7\n", payload=payload, **asked)
            self.assertFalse(record.exists())


@unittest.skipIf(os.name != "posix", "the stand-in CLI is a script with a shebang")
class OptionsOnStandardInputTest(unittest.TestCase):
    """doc-redact's options name what a document is redacted of, and every user of the machine can read the CLI's
    command line (``ps``). The options reach the CLI on its standard input, and nowhere else."""

    TERMS = (
        "Jane Roe",
        "Zoë Ångström",
        "王小明",
        "Ναταλία Παπαδοπούλου",
        "Kel \"Ox\" O'Brien-Umlin \\ Co",
        "Line One\nLine Two",
        "Ina" + chr(0x7F) + "Vosk Smiles " + chr(0x1F642),
    )

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="mfs"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.pack = self.folder / "doc-redact.mfpack"
        self.pack.write_bytes(b"pack")
        self.licence = self.folder / "licence.jwt"
        self.licence.write_bytes(b"licence")
        self.options: dict[str, Any] = {
            "doc-redact": {
                "deny_terms": list(self.TERMS),
                "regions": [{"page": 1, "bbox_pt": [72, 700, 200, 712], "exemption": None}],
                "rules": ["us_ssn"],
                "allow_undecodable_text": False,
            }
        }

    def _pieces(self) -> set[str]:
        """Every term and every word of five characters or more in one, each as it is and as JSON writes it."""
        pieces: set[str] = set()
        for term in self.TERMS:
            for piece in [term, *(word for word in term.split() if len(word) >= 5)]:
                pieces |= {piece, json.dumps(piece)[1:-1], json.dumps(piece, ensure_ascii=False)[1:-1]}
        return pieces

    def _backend(self, behaviour: str = "event", **settings: Any) -> tuple[SubprocessMfBackend, Path, Path]:
        script, record = _stand_in(self.folder, behaviour)
        return SubprocessMfBackend(packs=[self.pack], mf_bin=str(script), **settings), script, record

    def test_terms_reach_the_cli_on_its_standard_input_and_never_its_command_line(self) -> None:
        source = self.folder / "invoice.pdf"
        source.write_bytes(b"%PDF-1.7\n")
        backend, script, record = self._backend(license_path=self.licence)
        client = Client(runtime="local_nano", local_backend=backend)
        out_dir = self.folder / "out"
        for file, folder in ((source, None), (source.read_bytes(), out_dir)):
            with self.subTest(file=type(file).__name__, out_dir=folder is not None):
                client.analyze(file, model="doc-redact", model_options=self.options, output_dir=folder)
                seen = _seen(record)
                expected = [str(script), "analyze", "--pack", str(self.pack), "--license", str(self.licence)]
                expected += ["--models", "doc-redact", "--mode", "enforce"]
                expected += ["--out-dir", str(out_dir), "--output", "both"] if folder is not None else []
                self.assertEqual(seen["argv"], expected + ["--files-from", "-"])
                command_line = " ".join(seen["argv"])
                for piece in self._pieces():
                    self.assertNotIn(piece, command_line)
                    for name, value in seen["environ"].items():
                        self.assertNotIn(piece, f"{name}={value}")
                # One line in ASCII, whatever the terms hold (a line break, a quote, a delete, a face).
                self.assertTrue(seen["stdin"].isascii())
                self.assertEqual(seen["stdin"].count("\n"), 1)
                self.assertTrue(seen["stdin"].endswith("\n"))
                self.assertEqual(len(seen["asked"]), 1)
                self.assertEqual(seen["asked"][0]["model_options"], self.options)
                if isinstance(file, Path):
                    self.assertEqual(seen["asked"][0]["file"], str(source))

    def test_a_file_name_reaches_the_cli_as_it_is(self) -> None:
        # Each would reach the CLI as another name on a bare line: trimmed, read as an object, split in two.
        names = [" space at both ends.pdf ", '{"file": "other.pdf"}', "two\nlines.pdf", "tab\tinside.pdf", "--pack", "-"]
        backend, _, record = self._backend()
        self.addCleanup(backend.close)
        for name in names:
            for options in (None, self.options):
                with self.subTest(name=name, options=options is not None):
                    backend.analyze(
                        data=None,
                        file_path=Path(name),
                        models=["doc-redact"],
                        model_versions=None,
                        model_options=options,
                        mode="enforce",
                        output="both",
                        output_dir=None,
                        session_id=None,
                    )
                    # One CLI kept running reads one line a call: the last it read is this call's, whatever it held.
                    seen = _seen(record)
                    self.assertEqual(seen["asked"][-1], {"file": name, "model_options": options})
                    self.assertEqual(
                        seen["argv"][1:],
                        ["analyze", "--pack", str(self.pack), "--models", "doc-redact", "--mode", "enforce", "--files-from", "-"],
                    )
        self.assertEqual(len(_seen(record)["asked"]), 2 * len(names))
        self.assertEqual(len({run["pid"] for run in _runs(record)}), 1)

    def test_a_cli_that_repeats_its_line_never_has_it_repeated(self) -> None:
        # A CLI from before a line could carry options takes the line for a file's name, and names it when it refuses.
        for behaviour in ("repeat", "repeat-quoted"):
            with self.subTest(behaviour=behaviour):
                backend, _, _ = self._backend(behaviour)
                client = Client(runtime="local_nano", local_backend=backend)
                with self.assertRaises(LocalRuntimeError) as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)
                error = caught.exception
                said = "".join(traceback.format_exception(type(error), error, error.__traceback__))
                for piece in self._pieces():
                    self.assertNotIn(piece, said)
                self.assertNotIn("deny_terms", said)
                self.assertIn("<the line sent on standard input>", str(error))
                self.assertIn("Update the Milliframe CLI", str(error))
                self.assertIn("No such file or directory" if behaviour == "repeat" else "cannot read", str(error))

    def test_a_cli_that_refuses_before_reading_its_input_is_heard(self) -> None:
        backend, _, record = self._backend("refuse-unread")
        client = Client(runtime="local_nano", local_backend=backend)
        # More than a pipe holds, so the write meets a reader that has gone: the CLI's own words, never a broken pipe.
        many = {"doc-redact": {"deny_terms": [f"Term {n:06d} " + "x" * 200 for n in range(2000)]}}
        with self.assertRaisesRegex(LocalRuntimeError, "the licence has expired"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=many)
        self.assertNotIn("stdin", _seen(record))

    def test_options_the_cli_would_repeat_never_start_it(self) -> None:
        # The CLI names an options key that is no pack the call runs, and quotes an integer too large for it: a term put
        # in either place would come back in its refusal. The SDK refuses both first, naming neither.
        backend, _, record = self._backend()
        client = Client(runtime="local_nano", local_backend=backend)
        repeated = (
            {"Jane Roe": {}},
            {"doc-redact": {}, "Kel-Umlin": {"deny_terms": ["Jane Roe"]}},
            {"doc-redact": {"deny_terms": [4111111111111111111111]}},
            {"doc-redact": {"regions": [{"page": 1 << 63, "bbox_pt": [0, 0, 9, 9]}]}},
            {"doc-redact": {"deny_terms": [-(1 << 63)]}},
        )
        for options in repeated:
            with self.subTest(options=sorted(options)):
                with self.assertRaisesRegex(ValidationError, "model_options") as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=options)
                said = str(caught.exception)
                for piece in ("Jane", "Kel", "4111", "9223"):
                    self.assertNotIn(piece, said)
        self.assertFalse(record.exists())
        # The largest integers the CLI reads, either way, reach it as they are.
        largest = {"doc-redact": {"deny_terms": ["Jane Roe"], "regions": [{"page": (1 << 63) - 1}, {"page": 1 - (1 << 63)}]}}
        client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=largest)
        self.assertEqual(_seen(record)["asked"][0]["model_options"], largest)

    def test_a_cli_from_before_files_from_says_to_update(self) -> None:
        # A CLI from before --files-from - looks for a file named - and refuses: the error says what that means.
        backend, _, _ = self._backend("dash")
        client = Client(runtime="local_nano", local_backend=backend)
        with self.assertRaisesRegex(LocalRuntimeError, r"-: No such file or directory .*Update the Milliframe CLI"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)

    def test_a_wrapper_that_drops_standard_input_is_named(self) -> None:
        # A CLI that reads no line answers nothing: the error says where the file was to come from.
        _, real, record = self._backend()
        wrapper = self.folder / "mf-wrapper"
        wrapper.write_text(f'#!/bin/sh\nexec "{real}" "$@" < /dev/null\n', encoding="utf-8")
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
        client = Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[self.pack], mf_bin=str(wrapper)))
        with self.assertRaisesRegex(LocalRuntimeError, "emitted no JSON event.*standard input.*docker run -i"):
            client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=self.options)
        self.assertEqual(_seen(record)["asked"], [])

    def test_options_with_no_json_form_never_start_the_cli(self) -> None:
        backend, _, record = self._backend()
        client = Client(runtime="local_nano", local_backend=backend)
        unwritable = (
            {"doc-redact": {"deny_terms": ["Jane Roe"], "pad_pt": float("nan")}},
            {"doc-redact": {"deny_terms": {"Jane Roe"}}},
        )
        for options in unwritable:
            with self.subTest(options=sorted(options["doc-redact"])):
                with self.assertRaisesRegex(ValidationError, "must be JSON") as caught:
                    client.analyze(b"%PDF-1.7\n", model="doc-redact", model_options=options)
                self.assertNotIn("Jane", str(caught.exception))
        self.assertFalse(record.exists())

    def test_a_name_that_is_no_utf8_never_starts_the_cli(self) -> None:
        backend, _, record = self._backend()
        with self.assertRaisesRegex(LocalRuntimeError, "pass the file's bytes"):
            backend.analyze(
                data=None,
                file_path=Path("caf" + chr(0xDCE9) + ".pdf"),
                models=["doc-redact"],
                model_versions=None,
                model_options=None,
                mode="enforce",
                output="both",
                output_dir=None,
                session_id=None,
            )
        self.assertFalse(record.exists())


if __name__ == "__main__":
    unittest.main()
