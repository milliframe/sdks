"""The fail-closed checks: what an answer says, the receipt before any download, the digest before any byte.

Each check is proved on its own, beside an answer that passes, with stand-in transports that fail the test if a
request is sent where none may be.
"""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

from milliframe import (
    BatchJob,
    Client,
    CustodyReceipt,
    MilliframeError,
    PaymentRequiredError,
    RateLimitError,
    Reserved,
    ValidationError,
    VerificationError,
    compute_custody_digest,
    compute_event_result_sha256,
    compute_params_sha256,
    semantic_problems,
    sha256_bytes,
    verify_custody_digest,
)
from milliframe import semantics
from milliframe import verification as verification_module

BASE = "https://api.example.invalid"
STORAGE = "https://storage.example.invalid"
SIGNATURE = "A" * 86 + "=="
INPUT = b"%PDF-1.7 the source, with what must not leave it"
REDACTED = b"%PDF-1.7 the redacted document"


def receipt(
    *,
    input_bytes: bytes = INPUT,
    outputs: dict[str, str] | None = None,
    output_sha256: str | None = None,
    models: tuple[str, ...] = ("doc-redact",),
    model_options: dict[str, Any] | None = None,
    output: str = "both",
    mode: str = "enforce",
    signer: str = "none",
    key_id: str | None = None,
) -> dict[str, Any]:
    signed = signer != "none"
    body: dict[str, Any] = {
        "input_sha256": sha256_bytes(input_bytes),
        "output_sha256": output_sha256,
        "outputs_sha256": outputs,
        "bundle_sha256s": {model: "sha256:" + "a" * 64 for model in models},
        "pipeline_sha256s": {model: "sha256:" + "b" * 64 for model in models},
        "params_sha256": compute_params_sha256(list(models), model_options=model_options, output=output, mode=mode),
        "signer_kind": signer,
        "signing_key_id": key_id if signed else None,
        "signature": SIGNATURE if signed else None,
        "signed_at_utc": "2026-12-01T00:00:01Z" if signed else None,
    }
    body["digest_sha256"] = compute_custody_digest(body)
    return body


def event(
    *,
    ok: Any = False,
    verdict: str = "flag_segment",
    action: str | None = "release_redacted_document",
    bound: dict[str, str] | None = None,
    delivery: str = "self_hosted_container",
    signer: str = "none",
    key_id: str | None = None,
    versions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """An event of doc-redact whose receipt binds its own result: a redaction by default."""
    doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "session_id": "ses_semantics_0001",
        "delivery_mode": delivery,
        "mode": "enforce",
        "runtime_ms": 3,
        "engine_bundle": "milliframe-engine 0.2.0",
        "engine_bundle_hash": "sha256:" + "e" * 64,
        "model_versions": versions if versions is not None else {"doc-redact": "2026.12.0"},
        "models": {"doc-redact": {"verdict": {"flag_segment": "redacted", "ok": "sanitized", "review": "review"}.get(verdict, "refused")}},
        "ok": ok,
        "fused_verdict": verdict,
        "recommended_action": action,
        "reason_codes": [],
        "unavailable_modalities": [],
    }
    seal(doc, bound if bound is not None else {"redacted_pdf": sha256_bytes(REDACTED)}, signer=signer, key_id=key_id)
    return doc


def seal(doc: dict[str, Any], bound: dict[str, str], *, signer: str = "none", key_id: str | None = None) -> dict[str, Any]:
    """Bind an event's own result and the outputs given, so that every digest holds whatever the event says."""
    outputs = {"result": compute_event_result_sha256(doc), **bound}
    doc["custody"] = receipt(outputs=outputs, output="json", signer=signer, key_id=key_id)
    return doc


def codes(document: Any) -> set[str]:
    return {problem.code for problem in semantic_problems(document)}


def cloud_job(
    *,
    status: str = "completed",
    artifacts: dict[str, Any] | None = None,
    bound: dict[str, str] | None = None,
    signer: str = "milliframe_cloud_sig",
    key_id: str = "rcpt-key-test-0001",
    model_options: dict[str, Any] | None = None,
    delivery: str = "cloud_batch",
) -> dict[str, Any]:
    """A completed doc-redact Cloud job whose receipt holds: signed by the Cloud, binding the job's own request."""
    outputs = {"events_jsonl": sha256_bytes(b'{"event":1}\n'), "redacted_pdf": sha256_bytes(REDACTED)}
    if bound is not None:
        outputs = bound
    return {
        "schema_version": "1.0.0",
        "job_id": "job_0000000000000001",
        "status": status,
        "delivery_mode": delivery,
        "source_uri": "r2://scratch/org/input.pdf",
        "media_kind": "document",
        "models": ["doc-redact"],
        "model_options": model_options,
        "output": "both",
        "chunk_sec": None,
        "output_ttl_sec": 3600,
        "created_at_utc": "2026-12-01T00:00:00Z",
        "completed_at_utc": "2026-12-01T00:00:01Z",
        "artifacts": artifacts
        if artifacts is not None
        else {
            "structured_urls": {"redacted_pdf": f"{STORAGE}/redacted.pdf"},
            "events_jsonl_url": f"{STORAGE}/events.jsonl",
            "audit_certificate_url": f"{BASE}/v1/jobs/job_0000000000000001/receipt",
        },
        "custody": receipt(
            outputs=outputs,
            model_options=model_options,
            signer=signer,
            key_id=key_id if signer != "none" else None,
        ),
    }


class _Answer:
    """What ``urlopen`` hands back: a context manager with a status, headers and a body."""

    def __init__(self, body: bytes, content_type: str = "application/octet-stream", status: int = 200) -> None:
        self.status = status
        self.headers = {"Content-Type": content_type}
        self._body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)

    def __enter__(self) -> _Answer:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def no_request():
    """A transport that fails the test at the first request it is asked to send."""
    return patch("urllib.request.urlopen", side_effect=AssertionError("no HTTP request may be sent"))


def cloud() -> Client:
    return Client(api_key="test-key", base_url=BASE, max_retries=0)


class OkAndVerdictTest(unittest.TestCase):
    """Check 1: ``ok`` is true exactly when ``fused_verdict`` is ``ok``."""

    def test_ok_true_beside_flag_segment_or_block_is_refused(self) -> None:
        for verdict in ("flag_segment", "block"):
            with self.subTest(verdict=verdict):
                self.assertIn(semantics.OK_CONTRADICTS_VERDICT, codes(event(ok=True, verdict=verdict, action=None, bound={})))

    def test_every_other_contradiction_is_refused_too(self) -> None:
        self.assertIn(semantics.OK_CONTRADICTS_VERDICT, codes(event(ok=True, verdict="review", action=None, bound={})))
        self.assertIn(semantics.OK_CONTRADICTS_VERDICT, codes(event(ok=False, verdict="ok", action=None, bound={})))
        self.assertIn(semantics.OK_CONTRADICTS_VERDICT, codes(event(ok="true", verdict="ok", action=None, bound={})))

    def test_ok_false_is_no_failure_by_itself(self) -> None:
        # A transformation and a refusal both carry ok: false; neither contradicts itself.
        self.assertEqual(codes(event()), set())
        self.assertEqual(codes(event(verdict="block", action="do_not_release", bound={})), set())
        self.assertEqual(codes(event(ok=True, verdict="ok", action=None, bound={})), set())

    def test_verify_custody_digest_refuses_it_with_every_digest_holding(self) -> None:
        contradiction = event(ok=True, verdict="flag_segment")
        check = verify_custody_digest(contradiction, input_bytes=INPUT, outputs={"redacted_pdf": REDACTED})
        self.assertFalse(check.ok)
        self.assertEqual(check.codes, (semantics.OK_CONTRADICTS_VERDICT,))
        self.assertTrue(all(check.checked_files.values()))


class RefusalTest(unittest.TestCase):
    """Check 2: a refusal binds no output, names no file and recommends no release."""

    def test_block_binding_a_named_output_is_refused(self) -> None:
        refusal = event(verdict="block", action="do_not_release", bound={"redacted_pdf": sha256_bytes(REDACTED)})
        self.assertIn(semantics.REFUSAL_BINDS_OUTPUT, codes(refusal))

    def test_block_binding_output_sha256_or_naming_a_file_is_refused(self) -> None:
        refusal = event(verdict="block", action="do_not_release", bound={})
        refusal["custody"]["output_sha256"] = sha256_bytes(REDACTED)
        self.assertIn(semantics.REFUSAL_BINDS_OUTPUT, codes(refusal))
        refusal = event(verdict="block", action="do_not_release", bound={})
        refusal["artifacts"] = {"output_media_url": f"{STORAGE}/out.pdf"}
        self.assertIn(semantics.REFUSAL_BINDS_OUTPUT, codes(refusal))

    def test_block_recommending_a_release_is_refused(self) -> None:
        for action in ("release_document", "release_redacted_document", "forward_sanitized_payload", "release"):
            with self.subTest(action=action):
                self.assertIn(semantics.REFUSAL_RELEASE_ACTION, codes(event(verdict="block", action=action, bound={})))
        for action in ("do_not_release", "quarantine_artifact", "route_to_human_reviewer", None):
            with self.subTest(action=action):
                self.assertEqual(codes(event(verdict="block", action=action, bound={})), set())

    def test_a_failed_job_hands_nothing_on(self) -> None:
        failed = cloud_job(status="failed")
        found = codes(failed)
        self.assertIn(semantics.REFUSAL_BINDS_OUTPUT, found)
        clean = cloud_job(status="failed", artifacts={}, bound={"events_jsonl": sha256_bytes(b"{}")})
        self.assertNotIn(semantics.REFUSAL_BINDS_OUTPUT, codes(clean))


class InputAsOutputTest(unittest.TestCase):
    """Check 5 (its record half): a transformed answer binds no output under the input's own digest."""

    def test_an_event_binding_its_input_as_the_redacted_document_is_refused(self) -> None:
        echoed = event(bound={"redacted_pdf": sha256_bytes(INPUT)})
        self.assertIn(semantics.INPUT_AS_OUTPUT, codes(echoed))

    def test_every_verdict_but_ok_is_a_transformed_answer(self) -> None:
        for verdict, action in (
            ("flag_segment", "release_redacted_document"),
            ("review", "route_to_human_reviewer"),
            ("block", "do_not_release"),
            ("fail_open_timeout", None),
        ):
            with self.subTest(verdict=verdict):
                echoed = event(verdict=verdict, action=action, bound={"redacted_pdf": sha256_bytes(INPUT)})
                self.assertIn(semantics.INPUT_AS_OUTPUT, codes(echoed))
                check = verify_custody_digest(echoed, input_bytes=INPUT, outputs={"redacted_pdf": INPUT})
                self.assertIn(semantics.INPUT_AS_OUTPUT, check.codes)
        unread = event(bound={"redacted_pdf": sha256_bytes(INPUT)})
        unread["fused_verdict"] = None
        self.assertIn(semantics.INPUT_AS_OUTPUT, codes(unread))  # a verdict that is not "ok" is no clean pass-through

    def test_a_clean_pass_through_may_hand_its_input_on(self) -> None:
        passed = event(ok=True, verdict="ok", action="release_rewritten_document", bound={"redacted_pdf": sha256_bytes(INPUT)})
        self.assertEqual(passed["custody"]["outputs_sha256"]["redacted_pdf"], passed["custody"]["input_sha256"])
        self.assertEqual(codes(passed), set())
        check = verify_custody_digest(passed, input_bytes=INPUT, outputs={"redacted_pdf": INPUT})
        self.assertTrue(check.ok, check.problems)
        self.assertTrue(check.checked_files["output:redacted_pdf"])
        # Its bytes are still held to the digest it binds.
        changed = verify_custody_digest(passed, input_bytes=INPUT, outputs={"redacted_pdf": INPUT + b"!"})
        self.assertEqual(changed.codes, (semantics.OUTPUT_MISMATCH,))

    def test_a_job_binding_its_input_as_output_is_refused(self) -> None:
        job = cloud_job(bound={"events_jsonl": sha256_bytes(b"{}"), "redacted_pdf": sha256_bytes(INPUT)})
        self.assertIn(semantics.INPUT_AS_OUTPUT, codes(job))


class JobPassThroughTest(unittest.TestCase):
    """A job states no verdict of its own: alone it is held strictly; beside the event its receipt binds, that event's
    verdict decides, as it does for an event."""

    EVENTS = b'{"event":1}\n'

    def job_and_event(self, verdict: str, action: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
        answer = event(ok=verdict == "ok", verdict=verdict, action=action, bound={"redacted_pdf": sha256_bytes(INPUT)})
        result = answer["custody"]["outputs_sha256"]["result"]
        job = cloud_job(bound={"events_jsonl": sha256_bytes(self.EVENTS), "result": result, "redacted_pdf": sha256_bytes(INPUT)})
        return job, answer

    def test_a_job_alone_is_held_strictly(self) -> None:
        job, _ = self.job_and_event("ok", "release_rewritten_document")
        self.assertIn(semantics.INPUT_AS_OUTPUT, verify_custody_digest(job).codes)

    def test_the_event_its_receipt_binds_decides(self) -> None:
        job, clean = self.job_and_event("ok", "release_rewritten_document")
        check = verify_custody_digest(job, event=clean, outputs={"redacted_pdf": INPUT})
        self.assertTrue(check.ok, check.problems)
        self.assertTrue(check.checked_files["result"])
        job, flagged = self.job_and_event("flag_segment", "release_redacted_document")
        self.assertIn(semantics.INPUT_AS_OUTPUT, verify_custody_digest(job, event=flagged).codes)

    def test_an_event_the_receipt_does_not_bind_decides_nothing(self) -> None:
        job, clean = self.job_and_event("ok", "release_rewritten_document")
        stranger = copy.deepcopy(clean)
        stranger["recommended_action"] = "release_document"  # another answer than the one the receipt binds
        found = verify_custody_digest(job, event=stranger).codes
        self.assertIn(semantics.INPUT_AS_OUTPUT, found)
        self.assertIn(semantics.RESULT_MISMATCH, found)

    def test_another_outputs_echo_does_not_keep_the_record_from_being_read(self) -> None:
        job, _ = self.job_and_event("ok", "release_rewritten_document")
        with patch("urllib.request.urlopen", return_value=_Answer(self.EVENTS)) as send:
            self.assertEqual(cloud().download_output(BatchJob.from_dict(job), artifact="events_jsonl"), self.EVENTS)
        self.assertEqual(send.call_count, 1)
        # The artifact bound under the input's own digest stays refused before any request: a job alone states no verdict.
        with no_request() as send:
            with self.assertRaises(VerificationError) as caught:
                cloud().download_output(BatchJob.from_dict(job), artifact="redacted_pdf")
            send.assert_not_called()
        self.assertEqual(caught.exception.codes, (semantics.INPUT_AS_OUTPUT,))


class ReceiptFamilyAndBoundaryTest(unittest.TestCase):
    """Check 6: Milliframe's four key families, ``rel-key-`` included, and the Cloud signing boundary."""

    def test_rel_key_is_a_reserved_family(self) -> None:
        self.assertEqual(
            set(verification_module._RESERVED_KEY_PREFIXES), {"lic-key-", "rcpt-key-", "mfpack-key-", "rel-key-"}
        )

    def test_a_customer_key_under_any_reserved_name_is_refused(self) -> None:
        for prefix in ("rel-key-", "lic-key-", "rcpt-key-", "mfpack-key-"):
            with self.subTest(prefix=prefix):
                stated = receipt(outputs={"result": "sha256:" + "f" * 64}, signer="customer_sig", key_id=prefix + "selftest")
                check = verify_custody_digest(stated)
                self.assertFalse(check.ok)
                self.assertEqual(check.codes, (semantics.KEY_FAMILY,))
        own = receipt(outputs={"result": "sha256:" + "f" * 64}, signer="customer_sig", key_id="customer-own-key-01")
        self.assertTrue(verify_custody_digest(own).ok)

    def test_the_cloud_signs_under_rcpt_key_only(self) -> None:
        stated = receipt(outputs={"result": "sha256:" + "f" * 64}, signer="milliframe_cloud_sig", key_id="receipt-key-2026")
        self.assertEqual(verify_custody_digest(stated).codes, (semantics.KEY_FAMILY,))

    def test_signing_boundary(self) -> None:
        self.assertIn(semantics.SIGNER_BOUNDARY, codes(cloud_job(signer="none")))
        self.assertIn(
            semantics.SIGNER_BOUNDARY,
            codes(cloud_job(delivery="self_hosted_container", signer="milliframe_cloud_sig")),
        )
        offline = event(signer="milliframe_cloud_sig", key_id="rcpt-key-test-0001")
        self.assertIn(semantics.SIGNER_BOUNDARY, codes(offline))

    def test_other_cross_member_rules(self) -> None:
        self.assertIn(semantics.VERSIONS_MISMATCH, codes(event(versions={"doc-redact": "2026.12.0", "pii-audio": "2026.12.0"})))
        job = cloud_job(model_options={"doc-forensics": {}})
        self.assertIn(semantics.OPTIONS_FOR_ABSENT_PACK, codes(job))
        unbound = event()
        del unbound["custody"]["outputs_sha256"]["result"]
        self.assertIn(semantics.RESULT_UNBOUND, codes(unbound))


def parts(doc: dict[str, Any], *payloads: tuple[str, bytes]) -> _Answer:
    """A self-hosted server's answer in parts: the event, then each payload."""
    lines = ["--part", 'Content-Disposition: form-data; name="event"', "Content-Type: application/json", "", json.dumps(doc)]
    body = "\r\n".join(lines).encode()
    for name, data in payloads:
        head = "\r\n".join(
            ["", "--part", f'Content-Disposition: form-data; name="{name}"; filename="{name}.pdf"', "Content-Type: application/pdf", "", ""]
        )
        body += head.encode() + data
    body += b"\r\n--part--\r\n"
    return _Answer(body, "multipart/form-data; boundary=part")


class AnalyzeTest(unittest.TestCase):
    """Checks 1, 2 and 5 where the bytes are handed over: ``analyze(..., payload=True)`` and the plain answer."""

    def analyze(self, doc: dict[str, Any], *payloads: tuple[str, bytes], payload: bool = True) -> Any:
        answer = parts(doc, *payloads) if payload else _Answer(json.dumps(doc).encode(), "application/json")
        with patch("urllib.request.urlopen", return_value=answer):
            client = Client.from_local_server("http://127.0.0.1:8080")
            return client.analyze(INPUT, filename="input.pdf", model="doc-redact", payload=payload)

    def test_a_redaction_that_holds_hands_its_document_over(self) -> None:
        doc = event()
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(REDACTED)})
        result = self.analyze(doc, ("redacted_pdf", REDACTED))
        self.assertEqual(result.payload.data, REDACTED)
        self.assertFalse(result.event.ok)

    def test_ok_true_with_a_flag_segment_is_refused(self) -> None:
        doc = event(ok=True)
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(REDACTED)})
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, ("redacted_pdf", REDACTED))
        self.assertIn(semantics.OK_CONTRADICTS_VERDICT, caught.exception.codes)

    def test_a_refusal_handing_a_document_over_is_refused(self) -> None:
        doc = event(verdict="block", action="do_not_release", bound={})
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(REDACTED)})
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, ("redacted_pdf", REDACTED))
        self.assertIn(semantics.REFUSAL_BINDS_OUTPUT, caught.exception.codes)

    def test_the_input_handed_back_as_the_redacted_document_is_refused(self) -> None:
        for verdict, action in (("flag_segment", "release_redacted_document"), ("review", "route_to_human_reviewer")):
            with self.subTest(verdict=verdict):
                doc = event(verdict=verdict, action=action)
                doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(INPUT)})
                with self.assertRaises(VerificationError) as caught:
                    self.analyze(doc, ("redacted_pdf", INPUT))
                self.assertIn(semantics.INPUT_AS_OUTPUT, caught.exception.codes)

    def test_a_clean_pass_through_hands_its_input_back(self) -> None:
        doc = event(ok=True, verdict="ok", action="release_rewritten_document")
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(INPUT)})
        result = self.analyze(doc, ("redacted_pdf", INPUT))
        self.assertTrue(result.event.ok)
        self.assertEqual((result.payload.name, result.payload.data), ("redacted_pdf", INPUT))
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, ("redacted_pdf", INPUT + b"!"))  # held to its digest all the same
        self.assertIn(semantics.OUTPUT_MISMATCH, caught.exception.codes)

    def test_bytes_that_fail_their_digest_are_never_handed_over(self) -> None:
        doc = event()
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc), "redacted_pdf": sha256_bytes(REDACTED)})
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, ("redacted_pdf", REDACTED + b" changed"))
        self.assertIn(semantics.OUTPUT_MISMATCH, caught.exception.codes)

    def test_a_plain_answer_that_contradicts_itself_is_refused(self) -> None:
        doc = event(ok=True, verdict="block", action="release_document", bound={})
        doc["custody"] = None
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, payload=False)
        self.assertIn(semantics.OK_CONTRADICTS_VERDICT, caught.exception.codes)
        self.assertIn(semantics.REFUSAL_RELEASE_ACTION, caught.exception.codes)

    def test_a_plain_answer_is_held_to_its_receipt(self) -> None:
        doc = event(bound={})
        doc["custody"] = receipt(outputs={"result": compute_event_result_sha256(doc)}, output="json")
        self.assertFalse(self.analyze(doc, payload=False).ok)
        doc["recommended_action"] = "release_document"  # changed after the receipt was made
        with self.assertRaises(VerificationError) as caught:
            self.analyze(doc, payload=False)
        self.assertIn(semantics.RESULT_MISMATCH, caught.exception.codes)


class DownloadTest(unittest.TestCase):
    """Checks 3, 4 and 5: the receipt before any request, a bound digest, never the input, the digest before bytes."""

    def refused_before_any_request(self, job: dict[str, Any], code: str, artifact: str = "redacted_pdf", **kwargs: Any) -> None:
        with no_request() as send:
            with self.assertRaises(VerificationError) as caught:
                cloud().download_output(BatchJob.from_dict(job), artifact=artifact, **kwargs)
            send.assert_not_called()
        self.assertIn(code, caught.exception.codes)

    def test_a_receipt_that_does_not_hold_sends_no_request(self) -> None:
        job = cloud_job()
        job["custody"]["input_sha256"] = sha256_bytes(b"another input")  # the digest no longer binds it
        self.refused_before_any_request(job, semantics.DIGEST_MISMATCH)
        # verify_digest=False skips the comparison of bytes, never the receipt.
        self.refused_before_any_request(job, semantics.DIGEST_MISMATCH, verify_digest=False)

    def test_a_job_without_a_receipt_sends_no_request(self) -> None:
        job = cloud_job()
        job["custody"] = None
        self.refused_before_any_request(job, semantics.RECEIPT_MISSING)

    def test_a_receipt_of_another_request_sends_no_request(self) -> None:
        job = cloud_job()
        job["model_options"] = {"doc-redact": {"deny_terms": ["a term added later"]}}
        self.refused_before_any_request(job, semantics.REQUEST_MISMATCH)

    def test_an_unsigned_cloud_receipt_or_a_reserved_customer_key_sends_no_request(self) -> None:
        self.refused_before_any_request(cloud_job(signer="none"), semantics.SIGNER_BOUNDARY)
        offline = cloud_job(delivery="self_hosted_container", signer="customer_sig", key_id="rel-key-selftest")
        self.refused_before_any_request(offline, semantics.KEY_FAMILY)

    def test_a_failed_job_handing_a_file_on_sends_no_request(self) -> None:
        self.refused_before_any_request(cloud_job(status="failed"), semantics.REFUSAL_BINDS_OUTPUT)

    def test_an_artifact_missing_from_outputs_sha256_sends_no_request(self) -> None:
        job = cloud_job(bound={"events_jsonl": sha256_bytes(b'{"event":1}\n')})
        self.refused_before_any_request(job, semantics.OUTPUT_UNBOUND)

    def test_the_input_bound_as_the_artifact_sends_no_request(self) -> None:
        job = cloud_job(bound={"events_jsonl": sha256_bytes(b"{}"), "redacted_pdf": sha256_bytes(INPUT)})
        self.refused_before_any_request(job, semantics.INPUT_AS_OUTPUT)

    def test_a_job_that_holds_is_downloaded_once_and_its_bytes_held(self) -> None:
        job = BatchJob.from_dict(cloud_job())
        with patch("urllib.request.urlopen", return_value=_Answer(REDACTED)) as send:
            self.assertEqual(cloud().download_output(job, artifact="redacted_pdf"), REDACTED)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(send.call_args.args[0].full_url, f"{STORAGE}/redacted.pdf")

    def test_bytes_that_fail_their_digest_are_neither_returned_nor_written(self) -> None:
        job = BatchJob.from_dict(cloud_job())
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "redacted.pdf"
            with patch("urllib.request.urlopen", return_value=_Answer(INPUT)) as send:
                with self.assertRaises(VerificationError) as caught:
                    cloud().download_output(job, artifact="redacted_pdf", destination=target)
            self.assertEqual(send.call_count, 1)
            self.assertFalse(target.exists())
        self.assertEqual(caught.exception.codes, (semantics.OUTPUT_MISMATCH,))
        self.assertIsInstance(caught.exception, MilliframeError)

    def test_the_audit_certificate_is_held_to_the_jobs_own_receipt(self) -> None:
        stated = cloud_job()
        job = BatchJob.from_dict(stated)
        same = json.dumps(stated["custody"]).encode()
        with patch("urllib.request.urlopen", return_value=_Answer(same, "application/json")):
            self.assertEqual(cloud().download_output(job, artifact="audit_certificate"), same)
        other = copy.deepcopy(stated["custody"])
        other["input_sha256"] = sha256_bytes(b"another input")
        with patch("urllib.request.urlopen", return_value=_Answer(json.dumps(other).encode(), "application/json")):
            with self.assertRaises(VerificationError) as caught:
                cloud().download_output(job, artifact="audit_certificate")
        self.assertEqual(caught.exception.codes, (semantics.OUTPUT_MISMATCH,))

    def test_a_bare_url_carries_no_receipt_and_comes_back_as_it_is(self) -> None:
        with patch("urllib.request.urlopen", return_value=_Answer(b"anything")):
            self.assertEqual(cloud().download_output(f"{STORAGE}/anything"), b"anything")


def refusal(status: int, body: dict[str, Any]) -> urllib.error.HTTPError:
    """What ``urlopen`` raises for an answer of ``status``: the API's refusal, in JSON."""
    return urllib.error.HTTPError(f"{BASE}/v1/analyze", status, "refused", {"Content-Type": "application/json"}, io.BytesIO(json.dumps(body).encode()))  # type: ignore[arg-type]


def queued(media_kind: str, funding: str, reserved: dict[str, Any], max_duration_sec: int | None) -> _Answer:
    """``POST /v1/analyze``'s answer: the job, what pays for it and what it reserves while it runs."""
    job = cloud_job(status="queued", artifacts={})
    job.update(media_kind=media_kind, custody=None, completed_at_utc=None)
    envelope = {"job": job, "funding": funding, "watermark": funding == "sandbox", "max_duration_sec": max_duration_sec, "reserved": reserved}
    return _Answer(json.dumps(envelope).encode(), "application/json", status=202)


class UnitBillingTest(unittest.TestCase):
    """A Cloud job draws on minutes and scans included or bought before: no quote, no consent, no money per job."""

    def test_the_answer_says_what_pays_and_what_the_job_reserves(self) -> None:
        with patch("urllib.request.urlopen", return_value=queued("video", "plan", {"unit": "minute", "units": 12}, 720)) as send:
            job = cloud().create_job(source_uri="r2://scratch/org/clip.mp4", model="pii-video@2026.12", max_duration_sec=720)
        self.assertEqual(
            json.loads(send.call_args.args[0].data),
            {
                "models": ["pii-video"],
                "model_versions": {"pii-video": "2026.12"},
                "media_kind": "video",
                "source_uri": "r2://scratch/org/clip.mp4",
                "output": "both",
                "max_duration_sec": 720,
            },
        )
        self.assertEqual((job.funding, job.watermark, job.max_duration_sec), ("plan", False, 720))
        self.assertEqual(job.reserved, Reserved(unit="minute", units=12.0))
        with patch("urllib.request.urlopen", return_value=queued("document", "sandbox", {"unit": "scan", "units": 1}, None)) as send:
            scan = cloud().create_job(source_uri="r2://scratch/org/input.pdf", model="doc-redact", sandbox=True)
        self.assertIs(json.loads(send.call_args.args[0].data)["sandbox"], True)
        self.assertEqual((scan.funding, scan.watermark, scan.max_duration_sec), ("sandbox", True, None))
        self.assertEqual((scan.reserved.unit, scan.reserved.units), ("scan", 1.0))  # type: ignore[union-attr]

    def test_a_job_read_back_states_no_envelope_and_a_malformed_reservation_is_no_answer(self) -> None:
        with patch("urllib.request.urlopen", return_value=_Answer(json.dumps(cloud_job()).encode(), "application/json")):
            job = cloud().get_job("job_0000000000000001")
        self.assertEqual((job.funding, job.watermark, job.max_duration_sec, job.reserved), (None, None, None, None))
        for reserved in ({"unit": "scan"}, {"unit": "scan", "units": "1"}, {"unit": 1, "units": 1}):
            with self.subTest(reserved=reserved):
                with patch("urllib.request.urlopen", return_value=queued("document", "pack", reserved, None)):
                    with self.assertRaisesRegex(MilliframeError, "Malformed batch job response envelope"):
                        cloud().create_job(source_uri="r2://scratch/org/input.pdf", model="doc-redact")

    def test_no_quote_and_no_consent_are_left_to_send(self) -> None:
        import milliframe

        for retired in ("Quote", "QuoteLine", "Accept"):
            self.assertFalse(hasattr(milliframe, retired), retired)
        self.assertFalse(hasattr(Client, "create_quote"))
        with no_request():
            with self.assertRaises(TypeError):
                cloud().create_job(source_uri="r2://scratch/a.mp4", model="pii-video", accept={"quote_id": "q"})  # type: ignore[call-arg]
            with self.assertRaises(TypeError):
                Client.from_local_server().analyze(b"x", model="doc-redact", accept={"quote_id": "q"})  # type: ignore[call-overload]

    def test_a_refused_job_says_how_far_short_it_is(self) -> None:
        plan_short = {
            "error": "allowance_exhausted",
            "message": "This job may use 240 minutes of media and the plan has 12.5 left this month.",
            "unit": "media_minutes",
            "needed": 240,
            "plan_left": 12.5,
            "packs_left": 0,
            "resets_on": "2027-01-01",
        }
        packs_short = {"error": "units_exhausted", "message": "Add a pack.", "unit": "scans", "needed": 1, "packs_left": 0}
        for body, members in (
            (plan_short, ("media_minutes", 240.0, 12.5, 0.0, "2027-01-01")),
            (packs_short, ("scans", 1.0, None, 0.0, None)),
            ({"error": "allowance_exhausted", "message": "Short.", "needed": "240", "plan_left": True, "unit": 7}, (None, None, None, None, None)),
        ):
            with self.subTest(code=body["error"]):
                with patch("urllib.request.urlopen", side_effect=refusal(402, body)) as send:
                    with self.assertRaises(PaymentRequiredError) as caught:
                        cloud().create_job(source_uri="r2://scratch/a.mp4", model="pii-video", idempotency_key="idem-0000-0001")
                err = caught.exception
                self.assertEqual(send.call_count, 1)  # a 402 is never asked again
                self.assertEqual((err.status_code, err.code), (402, body["error"]))
                self.assertEqual((err.unit, err.needed, err.plan_left, err.packs_left, err.resets_on), members)

    def test_a_used_up_sandbox_month_is_not_asked_again(self) -> None:
        month = {"error": "sandbox_quota_exceeded", "message": "This month's free scans are used.", "resets_on": "2027-01-01"}
        busy = {"error": "concurrency_limit", "message": "1 job(s) are running.", "limit": 1, "in_flight": 1}
        client = Client(api_key="test-key", base_url=BASE, max_retries=2, retry_backoff_sec=0.001)
        for body, asked in ((month, 1), (busy, 3)):
            with self.subTest(code=body["error"]):
                with patch("urllib.request.urlopen", side_effect=[refusal(429, body) for _ in range(3)]) as send:
                    with self.assertRaises(RateLimitError) as caught:
                        client.create_job(source_uri="r2://scratch/a.pdf", model="doc-redact", idempotency_key="idem-0000-0002")
                self.assertEqual(send.call_count, asked)
                self.assertEqual(caught.exception.code, body["error"])
        self.assertEqual(caught.exception.extra, {"limit": 1, "in_flight": 1})

    def test_the_four_hour_cap_and_the_other_bounds_are_said_before_sending(self) -> None:
        with no_request():
            client = cloud()
            for kwargs in (
                {"max_duration_sec": 14401},
                {"max_duration_sec": 0},
                {"output_ttl_sec": 78001},
                {"output_ttl_sec": 60},
                {"chunk_sec": 301},
            ):
                with self.subTest(**kwargs):
                    with self.assertRaises(ValidationError):
                        client.create_job(source_uri="r2://scratch/a.mp4", model="pii-video", **kwargs)
            with self.assertRaisesRegex(ValidationError, "version pin"):  # a patch of five digits is no pin the API takes
                client.create_job(source_uri="r2://scratch/a.mp4", model="pii-video@2026.12.12345")

    def test_a_3d_asset_is_a_media_kind_of_its_own(self) -> None:
        with patch("urllib.request.urlopen", return_value=queued("3d", "pack", {"unit": "scan", "units": 1}, None)) as send:
            job = cloud().create_job(source_uri="r2://scratch/org/scene.usdz", model="hand-pose-3d", media_kind="3d")
        self.assertEqual(json.loads(send.call_args.args[0].data)["media_kind"], "3d")
        self.assertEqual((job.media_kind, job.funding, job.reserved.unit), ("3d", "pack", "scan"))  # type: ignore[union-attr]


class ProblemCodeParityTest(unittest.TestCase):
    """A caller branches on a code: both SDKs name each kind of problem alike, and name the same kinds."""

    def test_python_and_typescript_codes_are_one_list(self) -> None:
        import re

        source = (Path(__file__).resolve().parents[2] / "typescript" / "src" / "semantics.ts").read_text(encoding="utf-8")
        block = source[source.index("export const ProblemCode = {") : source.index("} as const;")]
        typescript = dict(re.findall(r"^\s*([A-Z_]+): '([a-z_]+)'", block, re.M))
        python = {
            name: value
            for name, value in vars(semantics).items()
            if name.isupper() and not name.endswith("_PREFIX") and isinstance(value, str) and re.fullmatch(r"[a-z_]+", value)
        }
        self.assertEqual(typescript, python)
        self.assertEqual(len(typescript), 21)


class CustodyReceiptTypeTest(unittest.TestCase):
    def test_a_receipt_object_built_in_code_is_held_alike(self) -> None:
        stated = receipt(outputs={"result": "sha256:" + "f" * 64}, signer="customer_sig", key_id="rel-key-01-selftest")
        typed = CustodyReceipt.from_dict(stated)
        self.assertEqual(verify_custody_digest(typed).codes, (semantics.KEY_FAMILY,))


if __name__ == "__main__":
    unittest.main()
