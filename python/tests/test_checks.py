"""The checks of a client (``audit_pdf``, ``audit_office``, ``redact_pdf``, ``redact_pdf_to``, ``sanitize_payload``,
``audit_weights``, ``read_events``) and ``Client.from_env``, on the Cloud API (a fake one on loopback servers), on a
self-hosted server (a stand-in on a Unix socket) and through a local runtime.

Every Cloud job here answers with what the engine wrote (``typescript/test/fixtures/engine/``): its event, its file, and
the engine's own digests of the input, the result and the request it ran, signed on the Cloud's side of the boundary.
"""

from __future__ import annotations

import json
import os
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from milliframe import (
    Analysis,
    ApiError,
    Client,
    InferenceEvent,
    JobFailedError,
    LocalNanoBackend,
    RateLimitError,
    SubprocessMfBackend,
    ValidationError,
    VerificationError,
    compute_custody_digest,
    compute_event_result_sha256,
    sha256_bytes,
)
from milliframe._multipart import form_data_boundary, read_form_data

FIXTURES = Path(__file__).resolve().parents[2] / "typescript" / "test" / "fixtures" / "engine"
ANSWERS: dict[str, dict[str, Any]] = json.loads((FIXTURES / "answers.json").read_text(encoding="utf-8"))
PDF = (FIXTURES / "invoice-with-identifiers.pdf").read_bytes()
MESSAGE = (FIXTURES / "tool-result-hidden-text.json").read_bytes()
RECORDED = {"doc-forensics": "doc-forensics-json", "doc-redact": "doc-redact", "agent-payload-cdr": "agent-payload-cdr"}
SIGNATURE = "A" * 86 + "=="


def never_read_whole(*sources: Path) -> Any:
    """``Path.read_bytes`` refused for ``sources``: a file sent by its path is read a piece at a time as it goes out."""
    real = Path.read_bytes

    def guarded(path: Path) -> bytes:
        if path in sources:
            raise AssertionError(f"{path.name} was read whole")
        return real(path)

    return patch.object(Path, "read_bytes", autospec=True, side_effect=guarded)


def recorded(key: str) -> tuple[str, bytes | None]:
    """The engine's recorded answer: its event line, and what the pack handed on beside it (or None)."""
    entry = ANSWERS[key]
    body = (FIXTURES / entry["body"]).read_bytes()
    boundary = form_data_boundary(entry["content_type"])
    if boundary is None:
        return body.decode("utf-8").strip(), None
    parts = read_form_data(body, boundary)
    event = next(part for part in parts if part.name == "event")
    other = next((part for part in parts if part.name != "event"), None)
    return event.data.decode("utf-8").strip(), (other.data if other is not None else None)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: Any) -> None:
        return None

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        request = {"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        self.server.seen.append(request)  # type: ignore[attr-defined]
        status, headers, out = self.server.respond(request)  # type: ignore[attr-defined]
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", **headers}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = _answer


def _serve(respond: Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]]) -> HTTPServer:
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []  # type: ignore[attr-defined]
    server.respond = respond  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


class FakeCloud:
    """The Cloud API and its storage on two loopback servers: uploads, jobs, and the files a finished job lists. A job's
    receipt binds the engine's recorded answer for its pack (``answer`` changes it), signed on the Cloud's side."""

    def __init__(self, **how: Any) -> None:
        self.how = how
        self.jobs: dict[str, dict[str, Any]] = {}
        self.files: dict[str, bytes] = {}
        self.api = _serve(self._api)
        self.storage = _serve(self._storage)
        self.base_url = f"http://127.0.0.1:{self.api.server_port}"
        self.storage_url = f"http://127.0.0.1:{self.storage.server_port}"
        self.client = Client(api_key="mf_test_key", base_url=self.base_url, retry_backoff_sec=0.001)

    def close(self) -> None:
        for server in (self.api, self.storage):
            server.shutdown()
            server.server_close()

    @property
    def seen(self) -> list[dict[str, Any]]:
        return self.api.seen + self.storage.seen  # type: ignore[attr-defined, no-any-return]

    def submitted(self) -> list[dict[str, Any]]:
        return [{**request, "json": json.loads(request["body"])} for request in self.api.seen if request["method"] == "POST" and request["path"] == "/v1/analyze"]  # type: ignore[attr-defined]

    @staticmethod
    def _json(status: int, body: Any) -> tuple[int, dict[str, str], bytes]:
        return status, {}, json.dumps(body).encode()

    def _storage(self, request: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        if request["method"] == "PUT":
            self.files[request["path"]] = request["body"]
            return 200, {}, b""
        if request["path"] in self.files:
            return 200, {"Content-Type": "application/octet-stream"}, self.files[request["path"]]
        return self._json(404, {"error": {"code": "not_found", "message": "no file"}})

    def _finish(self, job: dict[str, Any]) -> None:
        line, handed = self.how.get("answer", lambda job: recorded(RECORDED[job["models"][0]]))(job)
        event = json.loads(line)
        events = (line + "\n").encode()
        outputs = {"result": event["custody"]["outputs_sha256"]["result"], "events_jsonl": sha256_bytes(events)}
        artifacts: dict[str, Any] = {"events_jsonl_url": f"{self.storage_url}/out/{job['job_id']}/events.jsonl"}
        self.files[f"/out/{job['job_id']}/events.jsonl"] = self.how.get("events", lambda data: data)(events)
        for name, digest in event["custody"]["outputs_sha256"].items():
            if name == "result":
                continue
            outputs[name] = digest
            if handed is not None and self.how.get("list_payload", True):
                artifacts["structured_urls"] = {name: f"{self.storage_url}/out/{job['job_id']}/{name}"}
                self.files[f"/out/{job['job_id']}/{name}"] = self.how.get("payload", lambda data: data)(handed)
        custody = {
            "input_sha256": event["custody"]["input_sha256"],
            "output_sha256": None,
            "outputs_sha256": outputs,
            "bundle_sha256s": event["custody"]["bundle_sha256s"],
            "pipeline_sha256s": event["custody"]["pipeline_sha256s"],
            "params_sha256": event["custody"]["params_sha256"],
            "signer_kind": "milliframe_cloud_sig",
            "signing_key_id": "rcpt-key-test-0001",
            "signature": SIGNATURE,
            "signed_at_utc": "2026-12-16T00:01:00Z",
        }
        custody["digest_sha256"] = compute_custody_digest(custody)
        job.update(status="completed", completed_at_utc="2026-12-16T00:01:00Z", artifacts=artifacts, custody=custody)
        job.update(self.how.get("finished", lambda job: {})(job))

    def _api(self, request: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        path = urlsplit(request["path"]).path
        if request["method"] == "POST" and path == "/v1/uploads":
            asked = json.loads(request["body"])
            upload_id = f"up_{len(self.files) + len(self.jobs)}_{asked['size_bytes']}"
            return self._json(201, {
                "upload_id": upload_id,
                "upload_url": f"{self.storage_url}/uploads/{upload_id}",
                "upload_method": "PUT",
                "upload_headers": {"Content-Length": str(asked["size_bytes"])},
                "upload_expires_in_sec": 900,
                "source_uri": f"r2://scratch/org/uploads/{upload_id}",
            })  # fmt: skip
        if request["method"] == "POST" and path == "/v1/analyze":
            if self.how.get("busy", 0) > 0:
                self.how["busy"] -= 1
                body = {"error": {"code": "concurrency_limit", "message": "As many jobs are running as this account runs at once.", "limit": 1, "in_flight": 1}}
                return 429, {"Retry-After": "0"}, json.dumps(body).encode()
            asked = json.loads(request["body"])
            job = {
                "schema_version": "1.0.0",
                "job_id": f"job_0CHECK{len(self.jobs) + 1:06d}",
                "status": "queued",
                "delivery_mode": "cloud_batch",
                "source_uri": asked["source_uri"],
                "media_kind": asked["media_kind"],
                "models": asked["models"],
                "model_options": self.how["stated_options"] if "stated_options" in self.how else asked.get("model_options"),
                "output": asked["output"],
                "chunk_sec": None,
                "output_ttl_sec": 3600,
                "created_at_utc": "2026-12-16T00:00:00Z",
                "polls": 0,
            }
            self.jobs[job["job_id"]] = job
            shown = {key: value for key, value in job.items() if key != "polls"}
            return self._json(202, {"job": shown, "funding": "sandbox", "watermark": True, "max_duration_sec": None, "reserved": {"unit": "scan", "units": 1}})
        if request["method"] == "GET" and path.startswith("/v1/jobs/") and path.count("/") == 3:
            job = self.jobs.get(path.rsplit("/", 1)[1])
            if job is None:
                return self._json(404, {"error": {"code": "not_found", "message": "no job"}})
            job["polls"] += 1
            if job["status"] == "queued" and job["polls"] > self.how.get("polls_before_done", 0):
                self._finish(job)
            return self._json(200, {key: value for key, value in job.items() if key != "polls"})
        return self._json(404, {"error": {"code": "not_found", "message": path}})


class _Cloud(unittest.TestCase):
    def cloud(self, **how: Any) -> FakeCloud:
        fake = FakeCloud(**how)
        self.addCleanup(fake.close)
        return fake


class CloudChecksTest(_Cloud):
    def test_audit_pdf_uploads_once_submits_under_its_own_key_waits_and_holds_the_event(self) -> None:
        fake = self.cloud(polls_before_done=2)
        analysis = fake.client.audit_pdf(PDF, poll_interval=0.01)
        self.assertIsInstance(analysis, Analysis)
        self.assertEqual(analysis.event.fused_verdict, "ok")
        self.assertIsNone(analysis.payload)
        assert analysis.job is not None and analysis.job.custody is not None
        self.assertEqual(analysis.job.custody.input_sha256, sha256_bytes(PDF))
        (job,) = fake.submitted()
        self.assertEqual(job["json"], {"models": ["doc-forensics"], "media_kind": "document", "source_uri": job["json"]["source_uri"], "output": "json"})
        self.assertRegex(job["headers"]["idempotency-key"], r"^milliframe-[0-9a-f]{32}$")
        puts = [request for request in fake.storage.seen if request["method"] == "PUT"]  # type: ignore[attr-defined]
        self.assertEqual([put["body"] for put in puts], [PDF])
        self.assertTrue(all("authorization" not in request["headers"] for request in fake.storage.seen))  # type: ignore[attr-defined]
        self.assertEqual(len([request for request in fake.api.seen if request["method"] == "GET"]), 3)  # type: ignore[attr-defined]
        with self.assertRaises(ValidationError):
            fake.client.audit_pdf(PDF, evidence_text="yes")  # type: ignore[arg-type]

    def test_redact_pdf_fetches_the_pdf_the_job_lists_and_holds_it_to_its_receipt(self) -> None:
        fake = self.cloud()
        analysis = fake.client.redact_pdf(PDF)
        payload = analysis.payload
        assert payload is not None and analysis.job is not None and analysis.job.custody is not None
        self.assertEqual((payload.name, payload.filename, payload.content_type), ("redacted_pdf", "redacted.pdf", "application/pdf"))
        self.assertEqual(payload.sha256, analysis.job.custody.outputs_sha256["redacted_pdf"])  # type: ignore[index]
        self.assertEqual(payload.sha256, sha256_bytes(payload.data))
        self.assertEqual(fake.submitted()[0]["json"]["output"], "both")
        self.assertEqual(analysis.event.models["doc-redact"]["verdict"], "redacted")

    def test_redact_pdf_to_writes_a_new_file_or_replaces_only_a_pdf(self) -> None:
        fake = self.cloud()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "out.pdf"
            analysis = fake.client.redact_pdf_to(PDF, out)
            assert analysis.payload is not None
            self.assertEqual(out.read_bytes(), analysis.payload.data)
            with self.assertRaisesRegex(ValidationError, "already exists"):
                fake.client.redact_pdf_to(PDF, out)
            fake.client.redact_pdf_to(PDF, out, overwrite=True)
            script = Path(folder) / "run.pdf"
            script.write_text("#!/bin/sh\n")
            with self.assertRaisesRegex(ValidationError, "replaces only a PDF"):
                fake.client.redact_pdf_to(PDF, script, overwrite=True)
            source = Path(folder) / "in.pdf"
            source.write_bytes(PDF)
            with self.assertRaisesRegex(ValidationError, "the input itself"):
                fake.client.redact_pdf_to(source, source, overwrite=True)
            with self.assertRaisesRegex(ValidationError, "does not exist"):
                fake.client.redact_pdf_to(PDF, Path(folder) / "missing" / "out.pdf")
            submitted = len(fake.submitted())
            self.assertEqual(submitted, 2, "refusals before the run send nothing")
            refusing = self.cloud(answer=lambda job: (_refused_redaction(), None))
            with self.assertRaisesRegex(ApiError, "refused the file"):
                refusing.client.redact_pdf_to(PDF, Path(folder) / "never.pdf")
            self.assertFalse((Path(folder) / "never.pdf").exists())

    def test_an_answer_that_does_not_hold_is_refused(self) -> None:
        flip = self.cloud(payload=lambda data: data[:-3] + bytes([data[-3] ^ 1]) + data[-2:])
        with self.assertRaises(VerificationError) as caught:
            flip.client.redact_pdf(PDF)
        self.assertIn("output_mismatch", caught.exception.codes)
        unlisted = self.cloud(list_payload=False)
        with self.assertRaisesRegex(VerificationError, "states no link") as caught:
            unlisted.client.redact_pdf(PDF)
        self.assertIn("payload_missing", caught.exception.codes)
        events = self.cloud(events=lambda data: data + b"\n")
        with self.assertRaises(VerificationError) as caught:
            events.client.audit_pdf(PDF)
        self.assertIn("output_mismatch", caught.exception.codes)
        # The job states the request its receipt binds, and that is not the one sent: the client holds its own.
        other = self.cloud(stated_options=None)
        with self.assertRaisesRegex(VerificationError, "what ran is not what was asked") as caught:
            other.client.redact_pdf(PDF, terms=["Jordan Example"])
        self.assertIn("request_mismatch", caught.exception.codes)
        self.assertEqual(other.submitted()[0]["json"]["model_options"], {"doc-redact": {"deny_terms": ["Jordan Example"]}})
        stated = self.cloud(stated_options={"doc-redact": {"fill": "white"}})
        with self.assertRaises(VerificationError) as caught:
            stated.client.redact_pdf(PDF)
        self.assertIn("request_mismatch", caught.exception.codes)
        with self.assertRaises(VerificationError) as caught:
            self.cloud().client.audit_pdf(PDF + b"\n")
        self.assertIn("input_mismatch", caught.exception.codes)
        unsigned = self.cloud(finished=lambda job: {"custody": {**job["custody"], "signer_kind": "none", "signing_key_id": None, "signature": None, "signed_at_utc": None}})
        with self.assertRaises(VerificationError):
            unsigned.client.audit_pdf(PDF)
        bare = self.cloud(finished=lambda job: {"custody": None})
        with self.assertRaises(VerificationError) as caught:
            bare.client.audit_pdf(PDF)
        self.assertIn("receipt_missing", caught.exception.codes)

    def test_a_job_that_ends_without_an_answer_is_a_job_failed_error(self) -> None:
        failed = self.cloud(finished=lambda job: {"status": "failed", "error": {"code": "rejected_corrupt", "message": "the file could not be read", "retryable": False}})
        with self.assertRaises(JobFailedError) as caught:
            failed.client.audit_pdf(PDF)
        error = caught.exception
        self.assertIsInstance(error, ApiError)
        self.assertEqual((error.code, error.retryable, error.job_id), ("rejected_corrupt", False, "job_0CHECK000001"))
        self.assertIn("ended failed (rejected_corrupt): the file could not be read", str(error))
        expired = self.cloud(finished=lambda job: {"status": "expired"})
        with self.assertRaises(JobFailedError) as caught:
            expired.client.redact_pdf(PDF)
        self.assertEqual(caught.exception.code, "expired")
        silent = self.cloud(finished=lambda job: {"status": "failed", "error": None})
        with self.assertRaises(JobFailedError) as caught:
            silent.client.audit_pdf(PDF)
        self.assertEqual(caught.exception.code, "job_failed")
        retrying = self.cloud(finished=lambda job: {"status": "failed", "error": {"code": "internal", "message": "try again", "retryable": True}})
        job = retrying.client.create_job(file=PDF, filename="a.pdf", model="doc-forensics")
        with self.assertRaises(JobFailedError) as caught:
            retrying.client.wait_for_job(job.job_id, poll_interval=0.01, raise_on_failure=True)
        self.assertTrue(caught.exception.retryable)

    def test_a_file_checked_by_its_path_is_sent_as_it_is_read_and_held_by_what_was_sent(self) -> None:
        fake = self.cloud()
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "invoice.pdf"
            source.write_bytes(PDF)
            changed = Path(folder) / "changed.pdf"
            changed.write_bytes(PDF + b"\n")
            with never_read_whole(source, changed):
                analysis = fake.client.redact_pdf(source)
                with self.assertRaises(VerificationError) as caught:  # the receipt binds another input than the one sent
                    fake.client.audit_pdf(changed)
        assert analysis.payload is not None and analysis.job is not None and analysis.job.custody is not None
        self.assertEqual(analysis.job.custody.input_sha256, sha256_bytes(PDF))
        self.assertEqual([put["body"] for put in fake.storage.seen if put["method"] == "PUT"], [PDF, PDF + b"\n"])  # type: ignore[attr-defined]
        self.assertIn("input_mismatch", caught.exception.codes)

    def test_a_check_waits_for_room_under_the_same_key_within_its_time(self) -> None:
        busy = self.cloud(busy=5)
        self.assertEqual(busy.client.audit_pdf(PDF, poll_interval=0.001).event.fused_verdict, "ok")
        submissions = [request for request in busy.api.seen if request["path"] == "/v1/analyze"]  # type: ignore[attr-defined]
        self.assertEqual(len(submissions), 6)
        self.assertEqual(len({request["headers"]["idempotency-key"] for request in submissions}), 1, "one key for every submission")
        self.assertEqual(len([request for request in busy.storage.seen if request["method"] == "PUT"]), 1, "uploaded once")  # type: ignore[attr-defined]
        full = self.cloud(busy=10**9)
        with self.assertRaises(RateLimitError) as caught:
            full.client.audit_pdf(PDF, poll_interval=0.005, wait_timeout=0.05)
        self.assertEqual(caught.exception.code, "concurrency_limit")
        # How the job is waited for is said before anything is uploaded or submitted.
        early = self.cloud()
        for asked in ({"wait_timeout": 0}, {"poll_interval": -1}, {"wait_timeout": float("nan")}, {"poll_interval": True}):
            with self.assertRaises(ValidationError, msg=repr(asked)):
                early.client.audit_pdf(PDF, **asked)  # type: ignore[arg-type]
        self.assertEqual(early.seen, [])

    def test_read_events_holds_the_one_event_of_a_document_job_to_its_receipt(self) -> None:
        fake = self.cloud()
        analysis = fake.client.redact_pdf(PDF)
        assert analysis.job is not None and analysis.job.custody is not None
        events = fake.client.read_events(analysis.job)
        self.assertEqual([event.raw for event in events], [analysis.event.raw])
        receipt = dict(analysis.job.custody.raw)
        receipt["outputs_sha256"] = {**receipt["outputs_sha256"], "result": "sha256:" + "0" * 64}
        receipt["digest_sha256"] = compute_custody_digest(receipt)
        tampered = type(analysis.job).from_dict({**analysis.job.raw, "custody": receipt})
        with self.assertRaises(VerificationError) as caught:
            fake.client.read_events(tampered)
        self.assertIn("result_mismatch", caught.exception.codes)
        with self.assertRaisesRegex(ValidationError, "answer with the event itself"):
            Client.from_local_server().read_events(analysis.job)

    def test_the_cloud_runs_the_packs_a_job_names_and_none_is_chosen_for_one_that_names_none(self) -> None:
        fake = self.cloud()
        for call in (
            lambda: fake.client.create_job(file=PDF, filename="a.pdf"),
            lambda: fake.client.analyze(PDF, filename="invoice.pdf"),
            lambda: fake.client.create_job(source_uri="r2://scratch/a.pdf", media_kind="document"),
        ):
            with self.assertRaisesRegex(ValidationError, "Name the pack to run"):
                call()
        self.assertEqual(fake.seen, [], "nothing was sent")

    def test_each_check_sends_the_request_its_pack_reads(self) -> None:
        fake = self.cloud(answer=lambda job: recorded("doc-forensics-json"))
        for call in (
            lambda: fake.client.sanitize_payload('{"jsonrpc":"2.0"}', image_hosts=["*.example.org"], plain=True),
            lambda: fake.client.sanitize_payload("plain words", as_text=True),
            lambda: fake.client.audit_office(b"PK\x03\x04 a document", filename="memo.docx", evidence_text=True),
            lambda: fake.client.audit_weights(b"\x80\x02 a pickle", filename="model.PKL", allowed_globals=[("collections", "OrderedDict")], trusted_domains=["com.example"]),
        ):
            with self.assertRaises(VerificationError):  # the job answers with another pack's run
                call()
        jobs = [request["json"] for request in fake.submitted()]
        self.assertEqual([(job["models"][0], job["output"], job["media_kind"]) for job in jobs], [
            ("agent-payload-cdr", "both", "document"),
            ("agent-payload-cdr", "both", "document"),
            ("office-forensics", "json", "document"),
            ("agent-payload-cdr", "json", "document"),
        ])  # fmt: skip
        self.assertEqual([job["model_options"] for job in jobs], [
            {"agent-payload-cdr": {"input": "payload", "image_hosts": ["*.example.org"], "plain": True}},
            {"agent-payload-cdr": {"input": "text"}},
            {"office-forensics": {"evidence_text": True}},
            {"agent-payload-cdr": {"input": "artifact", "extension": "pkl", "allowed_globals": [["collections", "OrderedDict"]], "trusted_domains": ["com.example"]}},
        ])  # fmt: skip
        uploads = [json.loads(request["body"]) for request in fake.api.seen if request["path"] == "/v1/uploads"]  # type: ignore[attr-defined]
        self.assertEqual([(upload["filename"], upload["content_type"]) for upload in uploads], [
            ("payload.json", "application/json"),
            ("payload.txt", "text/plain; charset=utf-8"),
            ("memo.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("model.PKL", "application/octet-stream"),
        ])  # fmt: skip
        before = len(fake.seen)
        for call, words in (
            (lambda: fake.client.redact_pdf(PDF, rules="us_ssn"), "rules"),
            (lambda: fake.client.redact_pdf(PDF, terms=[""]), "terms"),
            (lambda: fake.client.redact_pdf(PDF, fill="red"), "fill"),
            (lambda: fake.client.redact_pdf(PDF, regions=[{"page": 0, "bbox_pt": [0, 0, 1, 1]}]), "page"),
            (lambda: fake.client.redact_pdf(PDF, regions=[{"page": 1, "bbox_pt": [0, 0, 1]}]), "bbox_pt"),
            (lambda: fake.client.redact_pdf(PDF, regions=[{"page": 1, "bbox_pt": [0, 0, float("nan"), 1]}]), "bbox_pt"),
            (lambda: fake.client.redact_pdf(PDF, regions=[{"page": 1, "bbox_pt": [0, 0, 1, 1], "exemptoin": "(b)(6)"}]), "no exemptoin"),
            (lambda: fake.client.sanitize_payload("x", tool_pin=[]), "tool_pin"),  # type: ignore[arg-type]
            (lambda: fake.client.sanitize_payload("x", image_hosts="a.example"), "image_hosts"),
            (lambda: fake.client.audit_weights(PDF, extension="safe.tensors"), "extension"),
            (lambda: fake.client.audit_weights(PDF, allowed_globals=[["os"]]), "allowed_globals"),
            (lambda: fake.client.audit_pdf(b""), "empty"),
        ):
            with self.assertRaisesRegex(ValidationError, words):
                call()
        self.assertEqual(len(fake.seen), before)


def _refused_redaction() -> str:
    """doc-redact's recorded answer with its verdict turned into a refusal that hands nothing on, its record bound again."""
    event = json.loads(recorded("doc-redact")[0])
    event["models"]["doc-redact"] = {**event["models"]["doc-redact"], "verdict": "refused", "state": "rejected_request", "output": None}
    event.update(fused_verdict="block", ok=False, recommended_action=None, reason_codes=[])
    custody = event["custody"]
    custody["outputs_sha256"] = {"result": compute_event_result_sha256(event)}
    custody["digest_sha256"] = compute_custody_digest(custody)
    return json.dumps(event)


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class _Replay(BaseHTTPRequestHandler):
    """A self-hosted server that answers each POST with the engine's recorded answer for the pack it names."""

    def log_message(self, *_args: Any) -> None:
        return None

    def address_string(self) -> str:
        return "unix-socket"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        received = self.rfile.read(length)
        model = parse_qs(urlsplit(self.path).query).get("models", [""])[0]
        parts = (self.headers.get("Accept") or "").startswith("multipart/form-data")
        key = RECORDED[model] if parts or model != "doc-redact" else "doc-redact-json"
        entry = ANSWERS[key]
        body = (FIXTURES / entry["body"]).read_bytes()
        content_type = entry["content_type"]
        if getattr(self.server, "strip", False):
            body, content_type = json.dumps({**json.loads(recorded(key)[0]), "custody": None}).encode(), "application/json"
        self.server.seen.append({  # type: ignore[attr-defined]
            "path": self.path, "options": self.headers.get("x-mf-model-options"), "body": received,
            "length": self.headers.get("Content-Length"), "chunked": self.headers.get("Transfer-Encoding"),
        })  # fmt: skip
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(hasattr(socketserver, "UnixStreamServer"), "Unix sockets")
class SelfHostedChecksTest(unittest.TestCase):
    def server(self, strip: bool = False) -> tuple[Client, list[dict[str, Any]]]:
        folder = tempfile.mkdtemp(prefix="mfc")
        path = os.path.join(folder, "mf.sock")
        server = _UnixServer(path, _Replay)
        server.seen = []  # type: ignore[attr-defined]
        server.strip = strip  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
            for name in os.listdir(folder):
                os.unlink(os.path.join(folder, name))
            os.rmdir(folder)

        self.addCleanup(stop)
        return Client.from_local_server(unix_socket=path), server.seen  # type: ignore[attr-defined]

    def test_the_event_at_once_and_the_payload_in_parts_all_held(self) -> None:
        client, seen = self.server()
        audit = client.audit_pdf(PDF)
        self.assertEqual((audit.event.fused_verdict, audit.payload, audit.job), ("ok", None, None))
        redaction = client.redact_pdf(PDF)
        assert redaction.payload is not None
        self.assertEqual(redaction.payload.name, "redacted_pdf")
        self.assertEqual([request["path"] for request in seen], ["/v1/analyze?models=doc-forensics", "/v1/analyze?models=doc-redact"])
        with self.assertRaises(VerificationError) as caught:  # the recorded run had no options; the check asks for input payload
            client.sanitize_payload(MESSAGE)
        self.assertIn("request_mismatch", caught.exception.codes)
        self.assertEqual(seen[-1]["options"], '{"agent-payload-cdr":{"input":"payload"}}')
        with self.assertRaisesRegex(ValidationError, "say how a Cloud job is waited for; a self-hosted server answers within the call"):
            client.audit_pdf(PDF, wait_timeout=10)
        stripped, _ = self.server(strip=True)
        with self.assertRaises(VerificationError) as caught:
            stripped.audit_pdf(PDF)
        self.assertIn("receipt_missing", caught.exception.codes)

    def test_a_file_given_by_its_path_goes_out_as_it_is_read_its_length_stated(self) -> None:
        client, seen = self.server()
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "invoice.pdf"
            source.write_bytes(PDF)
            changed = Path(folder) / "changed.pdf"
            changed.write_bytes(PDF[:-1])
            with never_read_whole(source, changed):
                self.assertEqual(client.audit_pdf(source).event.fused_verdict, "ok")
                redaction = client.redact_pdf(source)
                with self.assertRaises(VerificationError) as caught:  # the answer binds another input than the one sent
                    client.audit_pdf(changed)
        assert redaction.payload is not None
        self.assertEqual(redaction.payload.name, "redacted_pdf")
        self.assertIn("input_mismatch", caught.exception.codes)
        self.assertEqual([(request["body"], request["length"], request["chunked"]) for request in seen[:2]], [(PDF, str(len(PDF)), None)] * 2)


class _Recording(LocalNanoBackend):
    """A local runtime of its own: it records what it was asked, and answers with the engine's recorded run."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.asked: list[dict[str, Any]] = []

    def analyze(self, **asked: Any) -> InferenceEvent:
        self.asked.append(asked)
        return InferenceEvent.from_dict(json.loads(recorded(self.key)[0]))

    def analyze_payload(self, **asked: Any) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        self.asked.append(asked)
        line, handed = recorded(self.key)
        return json.loads(line), (None if handed is None else ("payload", handed))


class LocalChecksTest(unittest.TestCase):
    def test_a_local_runtime_runs_the_packs_it_is_given_where_a_call_names_none(self) -> None:
        backend = _Recording("doc-forensics-json")
        event = Client(runtime="local_nano", local_backend=backend).analyze(PDF)
        assert isinstance(event, InferenceEvent)
        self.assertEqual(backend.asked[-1]["models"], [])
        self.assertIsNone(backend.asked[-1]["model_versions"])

    def test_the_cli_record_is_held_to_the_request_it_was_given(self) -> None:
        backend = _Recording("doc-redact")
        client = Client(runtime="local_nano", local_backend=backend)
        analysis = client.redact_pdf(PDF)
        assert analysis.payload is not None
        self.assertEqual(analysis.payload.name, "redacted_pdf")
        self.assertEqual(backend.asked[-1]["models"], ["doc-redact"])
        # A runtime that ran without the terms it was given answers another request: refused.
        with self.assertRaises(VerificationError) as caught:
            client.redact_pdf(PDF, terms=["Jordan Example"])
        self.assertIn("request_mismatch", caught.exception.codes)
        with self.assertRaisesRegex(ValidationError, "the Milliframe CLI answers within the call"):
            client.redact_pdf(PDF, poll_interval=1)


class FromEnvTest(unittest.TestCase):
    def test_the_one_place_the_environment_says_files_go(self) -> None:
        cloud = Client.from_env({"MILLIFRAME_API_KEY": " mf_live_key "})
        self.assertEqual((cloud.runtime, cloud.base_url), ("cloud", "https://api.milliframe.com"))
        self.assertEqual(Client.from_env({"MILLIFRAME_API_KEY": "k", "MILLIFRAME_BASE_URL": "http://127.0.0.1:9/"}).base_url, "http://127.0.0.1:9")
        sock = Client.from_env({"MILLIFRAME_UNIX_SOCKET": "/run/mf/mf.sock"})
        self.assertEqual((sock.runtime, sock.unix_socket, sock.base_url), ("self_hosted", "/run/mf/mf.sock", "http://localhost"))
        tcp = Client.from_env({"MILLIFRAME_SERVER_URL": "http://127.0.0.1:8099"}, timeout=5)
        self.assertEqual((tcp.runtime, tcp.base_url, tcp.timeout), ("self_hosted", "http://127.0.0.1:8099", 5.0))
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "doc-redact.mfpack").write_bytes(b"pack")
            (Path(folder) / "notes.txt").write_text("not a pack")
            cli = Client.from_env({"MILLIFRAME_CLI": "mf", "MILLIFRAME_PACKS": folder, "MILLIFRAME_LICENSE": "/etc/mf/licence.jwt"}, timeout=9)
            backend = cli.local_backend
            assert isinstance(backend, SubprocessMfBackend)
            self.assertEqual((cli.runtime, [path.name for path in backend.packs], backend.timeout), ("local_nano", ["doc-redact.mfpack"], 9))
            self.assertEqual(str(backend.license_path), "/etc/mf/licence.jwt")
            empty = Path(folder) / "empty"
            empty.mkdir()
            with self.assertRaisesRegex(ValidationError, "no .mfpack file"):
                Client.from_env({"MILLIFRAME_CLI": "mf", "MILLIFRAME_PACKS": str(empty)})
        with self.assertRaisesRegex(ValidationError, "MILLIFRAME_UNIX_SOCKET and MILLIFRAME_API_KEY are both set"):
            Client.from_env({"MILLIFRAME_UNIX_SOCKET": "/s", "MILLIFRAME_API_KEY": "k"})
        with self.assertRaisesRegex(ValidationError, "Say where files go"):
            Client.from_env({"MILLIFRAME_API_KEY": "  "})
        with self.assertRaisesRegex(ValidationError, "MILLIFRAME_PACKS names"):
            Client.from_env({"MILLIFRAME_CLI": "mf"})


if __name__ == "__main__":
    unittest.main()
