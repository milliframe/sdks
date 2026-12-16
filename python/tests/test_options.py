"""Every analyze() option a runtime would leave unread is refused with ValidationError, and nothing is sent or run: a
Cloud job's own options on a self-hosted server and a local runtime, the local CLI's folder off it, a version pin where
the server runs the pack it mounts, and an output the answer would not bind."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from milliframe import Client, InferenceEvent, LocalNanoBackend, ValidationError, VerificationError

#: Each option of a Cloud job, with a value a caller could mean: none of them does anything off the Cloud.
JOB_OPTIONS: dict[str, Any] = {
    "preset": "faces",
    "chunk_sec": 60,
    "output_ttl_sec": 3600,
    "webhook_url": "https://hooks.example.invalid/milliframe",
    "max_duration_sec": 720,
    "sandbox": True,
    "idempotency_key": "options-0001",
    "wait": True,
    "poll_interval": 0.5,
    "wait_timeout": 30.0,
}

#: An event that holds as it is: no receipt, and nothing it says contradicts the rest.
EVENT: dict[str, Any] = {
    "schema_version": "1.0.0",
    "session_id": "sess_options_1",
    "delivery_mode": "self_hosted_container",
    "mode": "enforce",
    "runtime_ms": 1.0,
    "engine_bundle": "milliframe-engine 0.1.0",
    "engine_bundle_hash": "sha256:" + "1" * 64,
    "model_versions": {"doc-forensics": "2026.12.0"},
    "unavailable_modalities": [],
    "models": {"doc-forensics": {"revisions": 1}},
    "ok": True,
    "fused_verdict": "ok",
    "reason_codes": [],
    "custody": None,
}


class _Server(BaseHTTPRequestHandler):
    """Answers every request with EVENT, and keeps what was asked."""

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        self.rfile.read(length)
        self.server.seen.append((self.command, self.path))  # type: ignore[attr-defined]
        body = json.dumps(EVENT).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _answer  # noqa: N815

    def log_message(self, *args: object) -> None:
        """Keep the test output clean."""


class _Recording(LocalNanoBackend):
    """A runtime of your own that keeps each call it is given."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def analyze(self, **request: Any) -> InferenceEvent:
        self.calls.append(("analyze", request))
        return InferenceEvent.from_dict({**EVENT, "delivery_mode": "local_nano"})

    def analyze_payload(self, **request: Any) -> tuple[dict[str, Any], None]:
        self.calls.append(("analyze_payload", request))
        return {**EVENT, "delivery_mode": "local_nano"}, None


class RuntimeOptionsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _Server)
        self.server.seen = []  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.cloud = Client(api_key="mf_key", base_url=self.base, max_retries=0)
        self.server_client = Client.from_local_server(self.base, max_retries=0)
        self.backend = _Recording()
        self.local = Client(runtime="local_nano", local_backend=self.backend)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def seen(self) -> list[tuple[str, str]]:
        return self.server.seen  # type: ignore[attr-defined]

    def refused(self, client: Client, words: str, **call: Any) -> None:
        """``client.analyze(**call)`` is refused with ``words`` in the message, before any request or run."""
        call.setdefault("file", b"%PDF-1.7\n")
        with self.assertRaisesRegex(ValidationError, words) as caught:
            client.analyze(**call)
        self.assertEqual(caught.exception.code, "invalid_request")
        self.assertEqual(self.seen, [])
        self.assertEqual(self.backend.calls, [])

    def test_a_cloud_jobs_options_are_refused_off_the_cloud(self) -> None:
        for client, here in ((self.server_client, "a self-hosted server"), (self.local, "a local runtime")):
            for name, value in JOB_OPTIONS.items():
                with self.subTest(runtime=client.runtime, option=name):
                    self.refused(client, f"^{name} is an option of a Cloud job.*{here}", model="doc-forensics", **{name: value})
            with self.subTest(runtime=client.runtime, option="all"):
                self.refused(client, "^preset, chunk_sec, .*wait_timeout are options of a Cloud job", model="doc-forensics", **JOB_OPTIONS)

    def test_a_false_flag_asks_for_nothing(self) -> None:
        for client in (self.server_client, self.local):
            with self.subTest(runtime=client.runtime):
                event = client.analyze(b"%PDF-1.7\n", model="doc-forensics", sandbox=False, wait=False)
                self.assertEqual(event.fused_verdict, "ok")
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(len(self.backend.calls), 1)

    def test_a_remote_file_is_a_cloud_jobs_alone(self) -> None:
        for client in (self.server_client, self.local):
            with self.subTest(runtime=client.runtime):
                self.refused(client, "source_uri names a file a Cloud job reads", file=None, source_uri="r2://scratch/org/a.pdf")

    def test_the_folder_is_the_local_clis_alone(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.refused(self.cloud, "output_dir is the folder the local CLI writes", output_dir=folder, filename="a.pdf")
            self.refused(self.server_client, "output_dir is the folder.*pass payload=True", output_dir=folder)
            self.refused(self.local, "payload=True hands the payload back in the answer", output_dir=folder, payload=True)

    def test_a_server_runs_the_pack_it_mounts_whatever_a_pin_says(self) -> None:
        for pinned in (
            {"model": "doc-forensics@2026.12"},
            {"models": ["doc-forensics@latest-stable"]},
            {"model": "doc-forensics", "model_versions": {"doc-forensics": "2026.12.0"}},
            {"model_versions": {"doc-forensics": "2026.12"}},
        ):
            with self.subTest(pinned=pinned):
                self.refused(self.server_client, "version pin .*status\\(\\).models names its version", **pinned)

    def test_output_must_be_what_the_answer_binds(self) -> None:
        for client in (self.server_client, self.local):
            for output, payload in (("both", False), ("media", False), ("json", True), ("media", True)):
                with self.subTest(runtime=client.runtime, output=output, payload=payload):
                    self.refused(client, f"^output='{output}': .*output 'json'.*output 'both'", model="doc-forensics", output=output, payload=payload)
        # What the answer binds is asked for: an event (json), or the event and the payload (both).
        self.server_client.analyze(b"%PDF-1.7\n", model="doc-forensics", output="json")
        self.assertEqual(len(self.seen), 1)
        self.local.analyze(b"%PDF-1.7\n", model="doc-forensics", output="json")
        # Asked for, a payload answer is run, and then held to a receipt this stand-in does not carry.
        with self.assertRaisesRegex(VerificationError, "binds no result"):
            self.local.analyze(b"%PDF-1.7\n", model="doc-forensics", output="both", payload=True)
        self.assertEqual([kind for kind, _ in self.backend.calls], ["analyze", "analyze_payload"])

    def test_the_cli_writes_what_output_asks_for_into_its_folder(self) -> None:
        # Without a folder the answer is the event alone, as its record binds it: the runtime is told json.
        self.local.analyze(b"%PDF-1.7\n", model="doc-redact")
        kind, request = self.backend.calls[-1]
        self.assertEqual((kind, request["output"], request["output_dir"]), ("analyze", "json", None))
        with tempfile.TemporaryDirectory() as folder:
            for output, sent in ((None, "both"), ("json", "json"), ("media", "media"), ("both", "both")):
                with self.subTest(output=output):
                    self.local.analyze(b"%PDF-1.7\n", model="doc-redact", output=output, output_dir=folder)
                    kind, request = self.backend.calls[-1]
                    self.assertEqual((kind, request["output"], request["output_dir"]), ("analyze", sent, Path(folder)))

    def test_what_the_file_is_may_be_said_anywhere(self) -> None:
        # filename, content_type and media_kind describe the file: a server is sent the content type, the CLI reads
        # the file itself. A media kind that is none is refused all the same.
        for client in (self.server_client, self.local):
            with self.subTest(runtime=client.runtime):
                client.analyze(b"%PDF-1.7\n", filename="a.pdf", content_type="application/pdf", media_kind="document", model="doc-forensics")
                with self.assertRaisesRegex(ValidationError, "media_kind"):
                    client.analyze(b"%PDF-1.7\n", media_kind="spreadsheet", model="doc-forensics")

    def test_how_a_job_is_waited_for_takes_waiting(self) -> None:
        self.refused(self.cloud, "^poll_interval only says how analyze\\(\\) waits for the job: pass wait=True", poll_interval=0.5, filename="a.pdf")
        self.refused(self.cloud, "^wait_timeout only says", wait_timeout=30.0, filename="a.pdf")
        self.refused(self.cloud, "^poll_interval and wait_timeout only say", poll_interval=0.5, wait_timeout=30.0, wait=False, filename="a.pdf")

    def test_the_cloud_api_has_no_server_settings(self) -> None:
        self.refused(self.cloud, "mode and session_id are settings of a self-hosted server", mode="shadow", filename="a.pdf")
        self.refused(self.cloud, "mode and session_id", session_id="sess_1", filename="a.pdf")
        self.refused(self.cloud, "payload=True is for a self-hosted server or the local CLI", payload=True, filename="a.pdf")


if __name__ == "__main__":
    unittest.main()
