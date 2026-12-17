"""Both SDKs' calls of the Cloud API, held to the API's own OpenAPI document where it is mounted, never copied here.

    MILLIFRAME_API_DIR=/path/to/api make conformance

The API states its routes in ``<api>/openapi.gen.json`` (OpenAPI 3.1, generated from the service's own routes). This
part reads that file where it is mounted and holds the Python SDK (in this process) and the TypeScript SDK
(``typescript/dist``, in a Node.js subprocess) to it, item by item. Requests and answers are judged by JSON Schema
2020-12, the hash-pinned ``jsonschema`` of the integrations' environment:

* a request is sent as the API takes it: its route is one the document states, an API key goes where the route asks for
  one and nowhere else, and each parameter and body member is one the route states, of the form it states;
* a call whose request the document admits is sent exactly as the item states it, by both SDKs alike. Where an SDK
  checks a member before sending (a bound, a closed set, a version pin), it checks it where the API's own rule is: a
  value the API takes is sent, and one it refuses is not sent at all;
* every answer is read whole: each member the document states comes back where the SDK puts it, and the members of a
  402 refusal come back on its ``PaymentRequiredError``;
* the SDKs' types state what the API states: no member it does not send unless ``SDK_ONLY`` says why, none it sends
  left out, and each closed set of TypeScript values is the API's own;
* nothing is left out: every ``/v1/*`` operation is called, every member and parameter it takes is sent, every member
  of every answer is read, and every public method of either client is run here or ``NO_API_REQUEST`` says why not.

What this part leaves to others: the job, event and receipt records' own invariants (the contracts part,
``MILLIFRAME_META_DIR``), a pack's options and answers (the pack's own contract), and which HTTP status each refusal
code comes with, which the document does not state. It writes nothing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

import milliframe
from milliframe import Client, MilliframeError, ValidationError, compute_custody_digest, compute_params_sha256, semantics, sha256_bytes

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = "openapi.gen.json"
URI = "urn:milliframe:api:" + DOCUMENT
BASE = "https://api.example.invalid"
STORAGE = "https://storage.example.invalid"
KEY = "conformance-key"
JOB_ID = "job_conformance0001"
SOURCE = "r2://scratch/conformance/clip.mp4"
DOCUMENT_SOURCE = "r2://scratch/conformance/contract.pdf"
UPLOAD_BYTES = "conformance: the bytes of one upload"
#: The headers every request carries for HTTP itself, which no route states as a parameter.
TRANSPORT_HEADERS = frozenset(
    {"accept", "authorization", "content-type", "content-length", "user-agent", "host", "connection", "accept-encoding"}
)

# --- what is decided here, with why --------------------------------------------------------------------------------

#: How each SDK hands back each route's answer: the answer itself, or (POST /v1/analyze) the job with what pays for it
#: beside its own members. A route with no reading stated here fails the run: decide how the SDKs present it.
READS: dict[str, Callable[[Any], Any]] = {
    "GET /v1/status": lambda answer: answer,
    "POST /v1/uploads": lambda answer: answer,
    "POST /v1/analyze": lambda answer: {**answer["job"], **{name: value for name, value in answer.items() if name != "job"}},
    "GET /v1/jobs": lambda answer: answer["jobs"],
    "GET /v1/jobs/{job_id}": lambda answer: answer,
    "GET /v1/jobs/{job_id}/receipt": lambda answer: answer,
}
#: Where an object sits in the API's answers: a route, the status it answers with, and the members down to the object.
#: Every schema is reached this way, from the routes the SDKs call: none is named here.
Place = tuple[Any, ...]
#: Each answer type of the SDKs: its TypeScript name, and the places in the answers whose members it carries.
TYPES: dict[str, tuple[str, tuple[Place, ...]]] = {
    "Status": ("StatusResult", (("GET /v1/status", 200),)),
    "UploadTarget": ("UploadTarget", (("POST /v1/uploads", 201),)),
    "BatchJob": ("BatchJob", (("GET /v1/jobs/{job_id}", 200), ("POST /v1/analyze", 202))),
    "JobBilling": ("JobBilling", (("GET /v1/jobs/{job_id}", 200, "billing"),)),
    "JobArtifacts": ("JobArtifacts", (("GET /v1/jobs/{job_id}", 200, "artifacts"),)),
    "JobError": ("JobError", (("GET /v1/jobs/{job_id}", 200, "error"),)),
    "Reserved": ("Reserved", (("POST /v1/analyze", 202, "reserved"),)),
    "CustodyReceipt": ("CustodyReceipt", (("GET /v1/jobs/{job_id}/receipt", 200),)),
}
#: Every place whose members some answer here must carry, so that each is read: the types' own, and the objects the
#: SDKs read as plain maps (the signed upload headers) or unpack (the list of jobs).
COVERED: tuple[Place, ...] = (
    *(place for _, places in TYPES.values() for place in places),
    ("POST /v1/uploads", 201, "upload_headers"),
    ("GET /v1/jobs", 200),
)
#: Where the refusal codes and their members are stated: any route's refusal (they share one).
REFUSAL: Place = ("POST /v1/analyze", 402)
#: Members an SDK type carries that the document does not state, and why.
SELF_HOSTED_STATUS = "what a self-hosted server adds to its status; the Cloud API states status and message alone"
SDK_ONLY: dict[tuple[str, str], str] = {
    **{("Status", member): SELF_HOSTED_STATUS for member in ("models", "delivery_mode", "engine_bundle", "engine_bundle_hash", "license", "receipts", "dev_keys")},
    ("Status", "open"): "said by status: true exactly when it is ok",
    ("*", "raw"): "the answer as it was read, kept whole",
}
#: Members the document states that no SDK type carries under that name, and why.
NOT_TYPED: dict[tuple[str, str], str] = {
    ("BatchJob", "job"): "the analyze answer's job: its members are the BatchJob's own",
}
#: Request members the API takes that no SDK call sends, and why.
NOT_SENT: dict[tuple[str, str], str] = {
    ("POST /v1/analyze", "model"): "the SDKs send the list form, models, for one pack as for several",
}
#: Request members the SDKs check before sending, and how: there they must hold the API's own rule, at its edge.
CHECKED: dict[tuple[str, str], str] = {
    ("POST /v1/analyze", "media_kind"): "values",
    ("POST /v1/analyze", "output"): "values",
    ("POST /v1/analyze", "models"): "bounds",
    ("POST /v1/analyze", "chunk_sec"): "bounds",
    ("POST /v1/analyze", "output_ttl_sec"): "bounds",
    ("POST /v1/analyze", "max_duration_sec"): "bounds",
    ("POST /v1/uploads", "size_bytes"): "bounds",
}
#: The refusal codes ``PaymentRequiredError`` types the members of. The API answers them with 402; its document states
#: no status per code, so that much is said here.
PAYMENT_CODES = ("allowance_exhausted", "units_exhausted")
#: A value for each member a refusal may add, held to the document like every answer here.
REFUSAL_VALUES: dict[str, Any] = {"unit": "media_minutes", "needed": 240, "plan_left": 12.5, "packs_left": 0, "resets_on": "2027-01-01"}
#: Every public method of the two clients (Python, TypeScript), and the call that runs it here.
METHODS: dict[tuple[str, str], str] = {
    ("status", "status"): "status",
    ("health", "health"): "health",
    ("create_upload", "createUpload"): "create_upload",
    ("upload_file", "uploadBytes"): "upload_file",
    ("create_job", "createJob"): "create_job",
    ("analyze", "analyze"): "analyze",
    ("list_jobs", "listJobs"): "list_jobs",
    ("get_job", "getJob"): "get_job",
    ("get_receipt", "getReceipt"): "get_receipt",
    ("wait_for_job", "waitForJob"): "wait_for_job",
}
#: What a check sends: the requests of the methods run here, and nothing of its own.
CHECK = "a check: upload_file, create_job (with media_kind document and an idempotency key), wait_for_job and download_output, each run here"
#: Public methods that send the Cloud API nothing of their own, and what they do instead.
NO_API_REQUEST: dict[tuple[str, str | None], str] = {
    ("download_output", "downloadOutput"): "fetches the link a job states, from storage, once the job's receipt holds",
    ("from_local_server", "fromLocalServer"): "makes a client of a self-hosted server",
    ("from_env", "fromEnv"): "makes a client of the one place the environment names",
    ("local_backend", None): "the backend a local_nano client runs files through",
    ("close", None): "ends the CLI processes a local_nano client keeps running between calls",
    ("audit_pdf", "auditPdf"): CHECK,
    ("audit_office", "auditOffice"): CHECK,
    ("redact_pdf", "redactPdf"): CHECK,
    ("redact_pdf_to", None): "redact_pdf, and the PDF it hands on written to a file",
    ("sanitize_payload", "sanitizePayload"): CHECK,
    ("audit_weights", "auditWeights"): CHECK,
    ("read_events", "readEvents"): "fetches a job's events.jsonl through download_output, once the job's receipt holds",
}


def usage(message: str) -> None:
    print(f"conformance: {message}", file=sys.stderr)
    print(
        "  Mount the private api checkout and name it, for example:\n"
        "    MILLIFRAME_API_DIR=/path/to/api make conformance\n"
        "  Nothing of it is copied here; `make audit` does not need it.",
        file=sys.stderr,
    )
    raise SystemExit(2)


def mounted() -> Path | None:
    """``<api>/openapi.gen.json`` where ``MILLIFRAME_API_DIR`` names it, or None where it is not set."""
    named = os.environ.get("MILLIFRAME_API_DIR", "").strip()
    if not named:
        return None
    api = Path(named).expanduser().resolve()
    document = api / DOCUMENT
    if not document.is_file():
        usage(f"{document} is not there: is the api checkout mounted at that path?")
    if api == ROOT or ROOT in api.parents:
        usage(f"{api} is inside this repository: the API's document is read where it lives, never from here")
    return document


# --- the document --------------------------------------------------------------------------------------------------


class Document:
    """The API's OpenAPI document, as read: its ``/v1/*`` operations, and its schemas to hold instances to."""

    def __init__(self, raw: dict[str, Any]) -> None:
        try:
            import jsonschema
            from referencing import Registry, Resource
            from referencing.jsonschema import DRAFT202012
        except ImportError:
            raise SystemExit(
                "conformance: the API part judges by the hash-pinned jsonschema of the integrations' environment: "
                "run it through `make conformance`"
            ) from None
        self.raw = raw
        self._jsonschema = jsonschema
        self._registry = Registry().with_resource(URI, Resource.from_contents(raw, default_specification=DRAFT202012))
        self.operations: dict[str, dict[str, Any]] = {}
        for template, item in raw.get("paths", {}).items():
            if not template.startswith("/v1/"):
                continue
            for verb, operation in item.items():
                if verb in ("get", "put", "post", "delete", "patch"):
                    pointer = "/paths/" + template.replace("~", "~0").replace("/", "~1") + "/" + verb
                    pattern = "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)) + "$"
                    self.operations[f"{verb.upper()} {template}"] = {"pointer": pointer, "pattern": pattern, **operation}

    def at(self, pointer: str) -> Any:
        """The value at a JSON pointer, with every ``$ref`` on the way and at the end followed."""
        value: Any = self._followed(self.raw)
        for part in pointer.strip("/").split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            value = self._followed(value[int(key)] if isinstance(value, list) else value[key])
        return value

    def _followed(self, value: Any) -> Any:
        while isinstance(value, dict) and "$ref" in value and set(value) <= {"$ref", "description"}:
            value = self.at(value["$ref"].removeprefix("#"))
        return value

    def problems(self, pointer: str, instance: Any) -> list[str]:
        """Why ``instance`` is not what the schema at ``pointer`` states, or nothing."""
        fragment = urllib.parse.quote(pointer, safe="/~")
        validator = self._jsonschema.Draft202012Validator(
            {"$ref": f"{URI}#{fragment}"},
            registry=self._registry,
            format_checker=self._jsonschema.Draft202012Validator.FORMAT_CHECKER,
        )
        return sorted(f"{'/'.join(map(str, error.absolute_path)) or '(root)'}: {error.message}" for error in validator.iter_errors(instance))

    def route_of(self, method: str, path: str) -> str | None:
        for route, operation in self.operations.items():
            if route.startswith(method + " ") and re.match(operation["pattern"], path):
                return route
        return None

    def body_pointer(self, route: str) -> str | None:
        content = self.operations[route].get("requestBody", {}).get("content", {})
        return self.operations[route]["pointer"] + "/requestBody/content/application~1json/schema" if "application/json" in content else None

    def answer_pointer(self, route: str, status: int) -> str | None:
        responses = self.operations[route].get("responses", {})
        key = str(status) if str(status) in responses else "default" if status >= 400 and "default" in responses else None
        if key is None or "application/json" not in responses[key].get("content", {}):
            return None
        return self.operations[route]["pointer"] + f"/responses/{key}/content/application~1json/schema"

    def parameters(self, route: str) -> dict[tuple[str, str], tuple[str, dict[str, Any]]]:
        """Each parameter of a route by (where, lower-case name): its pointer and its own description."""
        found = {}
        for index, parameter in enumerate(self.operations[route].get("parameters", [])):
            found[(parameter["in"], parameter["name"].lower())] = (self.operations[route]["pointer"] + f"/parameters/{index}/schema", parameter)
        return found

    def members(self, pointer: str) -> set[str]:
        """The members an object schema states: its own, and those of every branch of ``allOf``."""
        schema = self.at(pointer)
        stated = set(schema.get("properties", {}))
        for index in range(len(schema.get("allOf", []))):
            branch = self.at(f"{pointer}/allOf/{index}")
            if "if" not in branch:
                stated |= set(branch.get("properties", {}))
        return stated

    def closed_set(self, pointer: str) -> list[Any] | None:
        """The values a schema closes a member to (``enum``, ``const``, any branch beside ``null``), or None."""
        schema = self.at(pointer)
        if "enum" in schema:
            return [value for value in schema["enum"] if value is not None]
        if "const" in schema:
            return [schema["const"]]
        for key in ("anyOf", "oneOf"):
            if key in schema:
                values: list[Any] = []
                for index, branch in enumerate(schema[key]):
                    if self.at(f"{pointer}/{key}/{index}").get("type") == "null":
                        continue
                    found = self.closed_set(f"{pointer}/{key}/{index}")
                    if found is None:
                        return None
                    values += found
                return values
        return None

    def place(self, place: Place) -> str | None:
        """The pointer of a place in the answers, or None where the document states no such answer."""
        route, status, *members = place
        pointer = self.answer_pointer(route, status) if route in self.operations else None
        if pointer is None:
            return None
        for member in members:
            if member not in self.members(pointer):
                return None
            pointer += f"/properties/{member}"
        return pointer

    def bounds(self, pointer: str) -> tuple[int | None, int | None]:
        """The lowest and highest whole number (or count of items) a schema takes, where it states them."""
        schema = self.at(pointer)
        for key in ("anyOf", "oneOf"):
            for index, branch in enumerate(schema.get(key, [])):
                if branch.get("type") in ("integer", "number", "array") or "$ref" in branch:
                    found = self.bounds(f"{pointer}/{key}/{index}")
                    if found != (None, None):
                        return found
        if schema.get("type") == "array":
            return schema.get("minItems"), schema.get("maxItems")
        low = schema.get("minimum", schema["exclusiveMinimum"] + 1 if "exclusiveMinimum" in schema else None)
        high = schema.get("maximum", schema["exclusiveMaximum"] - 1 if "exclusiveMaximum" in schema else None)
        return low, high


# --- the answers, every one held to the document before it is used --------------------------------------------------


def _digest(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def cloud_signer(document: Document) -> str | None:
    """The signer a Cloud job's receipt names, as the document states it: the one value of ``signer_kind`` the SDKs read
    as the Cloud's own (``semantics.CLOUD_SIGNER_PREFIX``)."""
    pointer = document.place(("GET /v1/jobs/{job_id}/receipt", 200))
    kinds = [kind for kind in (document.closed_set(f"{pointer}/properties/signer_kind") or []) if pointer and str(kind).startswith(semantics.CLOUD_SIGNER_PREFIX)]
    return kinds[0] if len(kinds) == 1 else None


def receipt(signer: str) -> dict[str, Any]:
    """A Cloud job's receipt: signed (in form) by the Cloud, binding its request, its events and its media."""
    stated: dict[str, Any] = {
        "input_sha256": _digest("conformance input"),
        "output_sha256": _digest("conformance output media"),
        "outputs_sha256": {"events_jsonl": _digest("conformance events"), "output_media": _digest("conformance output media")},
        "bundle_sha256s": {"pii-video": _digest("pii-video bundle"), "pii-audio": _digest("pii-audio bundle")},
        "pipeline_sha256s": {"pii-video": _digest("pii-video pipeline"), "pii-audio": _digest("pii-audio pipeline")},
        "params_sha256": compute_params_sha256(["pii-video", "pii-audio"], model_options={"pii-video": {"blur_style": "pixelate"}}, output="both", mode="enforce"),
        "signer_kind": signer,
        "signing_key_id": "rcpt-key-conformance-01",
        "signature": "A" * 86 + "==",
        "signed_at_utc": "2026-12-16T00:00:02Z",
    }
    stated["digest_sha256"] = compute_custody_digest(stated)
    return stated


def job(status: str, **members: Any) -> dict[str, Any]:
    stated: dict[str, Any] = {
        "schema_version": "1.0.0",
        "job_id": JOB_ID,
        "status": status,
        "delivery_mode": "cloud_batch",
        "source_uri": SOURCE,
        "media_kind": "video",
        "preset": None,
        "models": ["pii-video"],
        "model_versions": None,
        "resolved_model_versions": None,
        "output": "both",
        "model_options": None,
        "chunk_sec": 60,
        "output_ttl_sec": 3600,
        "webhook_url": None,
        "created_at_utc": "2026-12-16T00:00:00Z",
        "completed_at_utc": None,
        "expires_at_utc": None,
        "billing": None,
        "artifacts": None,
        "custody": None,
        "error": None,
    }
    stated.update(members)
    return stated


def upload(size: int, content_type: str | None) -> dict[str, Any]:
    upload_id = "upl_" + hashlib.sha256(f"{size}:{content_type}".encode()).hexdigest()[:32]
    headers = {"Content-Length": str(size)}
    if content_type is not None:
        headers["Content-Type"] = content_type
    return {
        "upload_id": upload_id,
        "upload_url": f"{STORAGE}/scratch/{upload_id}?X-Amz-Signature=conformance",
        "upload_method": "PUT",
        "upload_headers": headers,
        "upload_expires_in_sec": 900,
        "source_uri": f"r2://scratch/conformance/uploads/{upload_id}/clip.mp4",
    }


def answers(signer: str) -> dict[str, Any]:
    """The answers the items give: a status, jobs queued, completed and failed, and what POST /v1/analyze answers."""
    completed = job(
        "completed",
        preset="meeting_redaction",
        models=["pii-video", "pii-audio"],
        model_versions={"pii-video": "2026.12"},
        resolved_model_versions={"pii-video": "2026.12.0", "pii-audio": "2026.12.1"},
        model_options={"pii-video": {"blur_style": "pixelate"}},
        webhook_url="https://hooks.example.invalid/milliframe",
        completed_at_utc="2026-12-16T00:00:02Z",
        expires_at_utc="2026-12-16T01:00:02Z",
        billing={"billing_unit": "minute", "billable_units": 12, "media_duration_sec": 720.5, "chunks_processed": 13, "source_fps": 29.97, "billed_usd": 0},
        artifacts={
            "events_jsonl_url": f"{STORAGE}/out/{JOB_ID}/events.jsonl",
            "output_media_url": f"{STORAGE}/out/{JOB_ID}/redacted.mp4",
            "output_media_urls": {"redacted_audio": f"{STORAGE}/out/{JOB_ID}/redacted.wav"},
            "structured_urls": {"tracks_summary": f"{STORAGE}/out/{JOB_ID}/tracks.json"},
            "audit_certificate_url": f"{BASE}/v1/jobs/{JOB_ID}/receipt",
        },
        custody=receipt(signer),
    )
    failed = job(
        "failed",
        media_kind="document",
        source_uri=DOCUMENT_SOURCE,
        models=["doc-redact"],
        chunk_sec=None,
        error={"code": "rejected_corrupt", "message": "The file could not be read.", "retryable": False},
    )
    return {
        "status": {"status": "ok", "message": "The API is open."},
        "completed": completed,
        "failed": failed,
        "analyzed": {"job": job("queued"), "funding": "plan", "watermark": False, "max_duration_sec": 720, "reserved": {"unit": "minute", "units": 12}},
        "analyzed_scan": {
            "job": job("queued", media_kind="document", source_uri=DOCUMENT_SOURCE, models=["doc-redact"], chunk_sec=None),
            "funding": "sandbox",
            "watermark": True,
            "max_duration_sec": None,
            "reserved": {"unit": "scan", "units": 1},
        },
    }


# --- the items -----------------------------------------------------------------------------------------------------


def request(route: str, body: Any = None, *, path: str | None = None, query: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    method, template = route.split(" ", 1)
    return {"method": method, "path": path or template, "query": query or {}, "headers": headers or {}, "body": body}


def item(item_id: str, call: str, args: dict[str, Any], sends: list[dict[str, Any]], answers: dict[str, tuple[int, Any]], *, checked: bool = False) -> dict[str, Any]:
    return {"id": item_id, "call": call, "args": args, "sends": sends, "answers": {route: list(answer) for route, answer in answers.items()}, "checked": checked}


ONE_PACK = {"models": ["pii-video"], "media_kind": "video", "source_uri": SOURCE, "output": "both"}


def analyze_item(item_id: str, args: dict[str, Any], body: dict[str, Any], answer: tuple[int, Any], *, checked: bool = False) -> dict[str, Any]:
    return item(item_id, "create_job", {"source_uri": SOURCE, **args}, [request("POST /v1/analyze", body)], {"POST /v1/analyze": answer}, checked=checked)


def items(document: Document) -> tuple[list[dict[str, Any]], list[str]]:
    """Every item: the calls written out here, then those the document's own rules make (its closed sets, its
    bounds), then one 402 refusal for each code ``PaymentRequiredError`` types. Also why any could not be made."""
    signer = cloud_signer(document)
    if signer is None:
        return [], [f"the document names no one signer kind of the Cloud ({semantics.CLOUD_SIGNER_PREFIX}...) for a job's receipt"]
    said = answers(signer)
    status, completed, failed, analyzed, analyzed_scan = (said[name] for name in ("status", "completed", "failed", "analyzed", "analyzed_scan"))
    queued = (202, analyzed)
    every_member = {
        "models": ["pii-video", "pii-audio"],
        "model_versions": {"pii-video": "2026.12"},
        "media_kind": "video",
        "source_uri": SOURCE,
        "output": "json",
        "model_options": {"pii-video": {"blur_style": "pixelate"}},
        "preset": "meeting_redaction",
        "chunk_sec": 60,
        "output_ttl_sec": 7200,
        "webhook_url": "https://hooks.example.invalid/milliframe",
        "max_duration_sec": 720,
        "sandbox": False,
    }
    upload_size = len(UPLOAD_BYTES.encode("utf-8"))
    sent_upload = upload(upload_size, "video/mp4")
    written = [
        item("status", "status", {}, [request("GET /v1/status")], {"GET /v1/status": (200, status)}),
        item("status/module", "module_status", {}, [request("GET /v1/status")], {"GET /v1/status": (200, status)}),
        # The Cloud API has no /health: an SDK says so before anything is sent.
        item("health", "health", {}, [request("GET /health")], {}, checked=True),
        item(
            "upload",
            "create_upload",
            {"filename": "clip.mp4", "size_bytes": 1048576, "content_type": "video/mp4"},
            [request("POST /v1/uploads", {"filename": "clip.mp4", "size_bytes": 1048576, "content_type": "video/mp4"})],
            {"POST /v1/uploads": (201, upload(1048576, "video/mp4"))},
        ),
        item(
            "upload/no-media-type",
            "create_upload",
            {"filename": "notes.bin", "size_bytes": 12},
            [request("POST /v1/uploads", {"filename": "notes.bin", "size_bytes": 12})],
            {"POST /v1/uploads": (201, upload(12, None))},
        ),
        item(
            "upload/bytes",
            "upload_file",
            {"file": {"utf8": UPLOAD_BYTES}, "filename": "clip.mp4", "content_type": "video/mp4"},
            [request("POST /v1/uploads", {"filename": "clip.mp4", "size_bytes": upload_size, "content_type": "video/mp4"})],
            {"POST /v1/uploads": (201, sent_upload)},
        ),
        analyze_item("analyze/one-pack", {"model": "pii-video"}, ONE_PACK, queued),
        item(
            "analyze/every-member",
            "create_job",
            {
                "source_uri": SOURCE,
                "models": ["pii-video@2026.12", "pii-audio"],
                "media_kind": "video",
                "model_options": {"pii-video": {"blur_style": "pixelate"}},
                "preset": "meeting_redaction",
                "output": "json",
                "chunk_sec": 60,
                "output_ttl_sec": 7200,
                "webhook_url": "https://hooks.example.invalid/milliframe",
                "max_duration_sec": 720,
                "sandbox": False,
                "idempotency_key": "conformance-0001",
            },
            [request("POST /v1/analyze", every_member, headers={"idempotency-key": "conformance-0001"})],
            {"POST /v1/analyze": (202, analyzed)},
        ),
        item(
            "analyze/the-earlier-job-of-a-key",
            "create_job",
            {"source_uri": SOURCE, "model": "pii-video", "idempotency_key": "conformance-0002"},
            [request("POST /v1/analyze", ONE_PACK, headers={"idempotency-key": "conformance-0002"})],
            {"POST /v1/analyze": (200, analyzed)},
        ),
        item(
            "analyze/a-scan-in-the-sandbox",
            "create_job",
            {"source_uri": DOCUMENT_SOURCE, "model": "doc-redact", "sandbox": True},
            [request("POST /v1/analyze", {"models": ["doc-redact"], "media_kind": "document", "source_uri": DOCUMENT_SOURCE, "output": "both", "sandbox": True})],
            {"POST /v1/analyze": (202, analyzed_scan)},
        ),
        item(
            "analyze/bytes-uploaded-then-waited-for",
            "analyze",
            {"file": {"utf8": UPLOAD_BYTES}, "filename": "clip.mp4", "model": "pii-video", "wait": True},
            [
                request("POST /v1/uploads", {"filename": "clip.mp4", "size_bytes": upload_size, "content_type": "video/mp4"}),
                request("POST /v1/analyze", {**ONE_PACK, "source_uri": sent_upload["source_uri"]}),
                request("GET /v1/jobs/{job_id}", path=f"/v1/jobs/{JOB_ID}"),
            ],
            {"POST /v1/uploads": (201, sent_upload), "POST /v1/analyze": (202, analyzed), "GET /v1/jobs/{job_id}": (200, completed)},
        ),
        item("jobs", "list_jobs", {"limit": 100}, [request("GET /v1/jobs", query={"limit": "100"})], {"GET /v1/jobs": (200, {"jobs": [completed, failed]})}),
        item("jobs/default-limit", "list_jobs", {}, [request("GET /v1/jobs", query={"limit": "20"})], {"GET /v1/jobs": (200, {"jobs": []})}),
        item("job/completed", "get_job", {"job_id": JOB_ID}, [request("GET /v1/jobs/{job_id}", path=f"/v1/jobs/{JOB_ID}")], {"GET /v1/jobs/{job_id}": (200, completed)}),
        item("job/failed", "get_job", {"job_id": JOB_ID}, [request("GET /v1/jobs/{job_id}", path=f"/v1/jobs/{JOB_ID}")], {"GET /v1/jobs/{job_id}": (200, failed)}),
        item("job/waited-for", "wait_for_job", {"job_id": JOB_ID}, [request("GET /v1/jobs/{job_id}", path=f"/v1/jobs/{JOB_ID}")], {"GET /v1/jobs/{job_id}": (200, completed)}),
        item(
            "receipt",
            "get_receipt",
            {"job_id": JOB_ID},
            [request("GET /v1/jobs/{job_id}/receipt", path=f"/v1/jobs/{JOB_ID}/receipt")],
            {"GET /v1/jobs/{job_id}/receipt": (200, completed["custody"])},
        ),
    ]
    # A version pin the SDKs check: the API's own pattern decides which is sent and which is said before sending.
    for pin in ("2026.12", "2026.12.1234", "2026.12.12345", "latest-stable"):
        written.append(analyze_item(f"analyze/pin/{pin}", {"model": f"pii-video@{pin}"}, {**ONE_PACK, "model_versions": {"pii-video": pin}}, queued, checked=True))

    made, unmade = [], []
    for (route, member), how in CHECKED.items():
        pointer = document.body_pointer(route) if route in document.operations else None
        if pointer is None or member not in document.at(pointer).get("properties", {}):
            unmade.append(f"{route} takes no {member} any more: the SDKs' own check of it should go, and CHECKED with it")
            continue
        member_pointer = f"{pointer}/properties/{member}"
        if how == "values":
            values = document.closed_set(member_pointer)
            if values is None:
                unmade.append(f"{route} no longer closes {member} to a set: the SDKs' own check of it should go")
                continue
            for value in [*values, f"not-{values[0]}"]:
                made.append(analyze_item(f"analyze/{member}/{value}", {"model": "pii-video", member: value}, {**ONE_PACK, member: value}, queued, checked=True))
            continue
        low, high = document.bounds(member_pointer)
        if low is None and high is None:
            unmade.append(f"{route} no longer bounds {member}: the SDKs' own check of it should go")
            continue
        for value in [edge for edge in (low, None if low is None else low - 1, high, None if high is None else high + 1) if edge is not None]:
            if route == "POST /v1/uploads":
                body = {"filename": "clip.mp4", "size_bytes": value, "content_type": "video/mp4"}
                made.append(item(f"upload/{member}/{value}", "create_upload", dict(body), [request(route, body)], {route: (201, upload(max(value, 1), "video/mp4"))}, checked=True))
            elif member == "models":
                packs = [f"pack-{index:02d}" for index in range(1, value + 1)]
                made.append(analyze_item(f"analyze/{member}/{value}", {"models": packs}, {**ONE_PACK, "models": packs}, queued, checked=True))
            else:
                made.append(analyze_item(f"analyze/{member}/{value}", {"model": "pii-video", member: value}, {**ONE_PACK, member: value}, queued, checked=True))

    for code in PAYMENT_CODES:
        added = refusal_members(document, code)
        missing = sorted(added - set(REFUSAL_VALUES))
        if missing:
            unmade.append(f"refusal {code} adds {', '.join(missing)}, for which REFUSAL_VALUES has no value")
            continue
        body = {"error": code, "message": f"The job is refused: {code}.", **{member: REFUSAL_VALUES[member] for member in sorted(added)}}
        made.append(analyze_item(f"refusal/{code}", {"model": "pii-video"}, ONE_PACK, (402, body)))
    return written + made, unmade


def refusal_members(document: Document, code: str) -> set[str]:
    """The members a refusal code adds to ``error`` and ``message``: those it requires, and those it may carry."""
    pointer = document.place(REFUSAL)
    if pointer is None:
        return set()
    refusal = document.at(pointer)
    added: set[str] = set()
    for rule in refusal.get("allOf", []):
        if rule.get("if", {}).get("properties", {}).get("error", {}).get("const") == code:
            added |= set(rule.get("then", {}).get("required", []))
    for member, rule in refusal.get("dependentSchemas", {}).items():
        allowed = rule.get("properties", {}).get("error", {})
        if code in allowed.get("enum", []) or allowed.get("const") == code:
            added.add(member)
    return added


# --- the Python SDK ------------------------------------------------------------------------------------------------


class _Answer:
    def __init__(self, body: bytes, status: int) -> None:
        self.status = status
        self.headers = {"Content-Type": "application/json"}
        self._body = io.BytesIO(body)

    def read(self) -> bytes:
        return self._body.read()

    def __enter__(self) -> _Answer:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _bytes_of(args: dict[str, Any]) -> dict[str, Any]:
    return {name: value["utf8"].encode("utf-8") if isinstance(value, dict) and set(value) == {"utf8"} else value for name, value in args.items()}


PY_CALLS: dict[str, Callable[[Client, dict[str, Any]], Any]] = {
    "status": lambda client, args: client.status(),
    "module_status": lambda client, args: milliframe.status(base_url=BASE),
    "health": lambda client, args: client.health(),
    "create_upload": lambda client, args: client.create_upload(**args),
    "upload_file": lambda client, args: client.upload_file(**_bytes_of(args)),
    "create_job": lambda client, args: client.create_job(**_bytes_of(args)),
    "analyze": lambda client, args: client.analyze(**_bytes_of(args)),
    "list_jobs": lambda client, args: client.list_jobs(**args),
    "get_job": lambda client, args: client.get_job(args["job_id"]),
    "get_receipt": lambda client, args: client.get_receipt(args["job_id"]),
    "wait_for_job": lambda client, args: client.wait_for_job(args["job_id"]),
}


def plain(value: Any) -> Any:
    """What an SDK handed back, as JSON: a dataclass by its fields (``raw`` aside), a tuple as a list."""
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: plain(getattr(value, field.name)) for field in fields(value) if field.name != "raw"}
    if isinstance(value, (list, tuple)):
        return [plain(entry) for entry in value]
    if isinstance(value, dict):
        return {str(name): plain(entry) for name, entry in value.items()}
    return value


def answer_for(document: Document, answers: dict[str, list[Any]], method: str, url: str) -> tuple[int, bytes]:
    """What the stand-in API answers a request: the item's answer to its route, 200 at the upload link, 404 elsewhere."""
    parts = urllib.parse.urlsplit(url)
    if f"{parts.scheme}://{parts.netloc}" == STORAGE:
        return 200, b""
    route = document.route_of(method, parts.path)
    if route in answers:
        status, body = answers[route]
        return status, json.dumps(body).encode("utf-8")
    return 404, json.dumps({"error": "not_found", "message": "No such route."}).encode("utf-8")


def run_python(document: Document, entry: dict[str, Any], typed: list[str]) -> dict[str, Any]:
    sent: list[dict[str, Any]] = []

    def transport(request: Any, timeout: float | None = None) -> _Answer:
        data = request.data
        if data is not None and not isinstance(data, (bytes, bytearray)):
            data = b"".join(data)  # an upload goes out in pieces
        sent.append(
            {
                "method": request.get_method(),
                "url": request.full_url,
                "headers": {name.lower(): value for name, value in request.header_items()},
                "body": None if data is None else base64.b64encode(bytes(data)).decode("ascii"),
            }
        )
        status, body = answer_for(document, entry["answers"], request.get_method(), request.full_url)
        if 200 <= status < 300:
            return _Answer(body, status)
        raise urllib.error.HTTPError(request.full_url, status, "refused", {"Content-Type": "application/json"}, io.BytesIO(body))  # type: ignore[arg-type]

    outcome: dict[str, Any] = {"sent": sent, "result": None, "raised": None, "refused": False}
    with patch("urllib.request.urlopen", side_effect=transport):
        client = Client(api_key=KEY, base_url=BASE, max_retries=0)
        try:
            outcome["result"] = plain(PY_CALLS[entry["call"]](client, copy.deepcopy(entry["args"])))
        except ValidationError as err:
            outcome["refused"] = not sent
            outcome["raised"] = {"class": type(err).__name__, "code": err.code, "typed": {}}
        except MilliframeError as err:
            code = getattr(err, "code", None)
            outcome["raised"] = {"class": type(err).__name__, "code": code, "typed": {name: getattr(err, name, None) for name in typed}}
    return outcome


def python_typed_members() -> list[str]:
    """The members ``PaymentRequiredError`` types beyond those of every ``ApiError``."""
    return sorted(name for name, value in vars(milliframe.PaymentRequiredError).items() if isinstance(value, property))


# --- the TypeScript SDK --------------------------------------------------------------------------------------------


def run_typescript(entries: list[dict[str, Any]], typed: list[str]) -> dict[str, Any]:
    dist = ROOT / "typescript" / "dist" / "index.js"
    if not dist.is_file():
        raise SystemExit("conformance: typescript/dist is not built (make conformance builds it)")
    names = sorted({ts for ts, _ in TYPES.values()} | {"MilliframeClient", "ApiError", "PaymentRequiredError"})
    plan = {"base": BASE, "storage": STORAGE, "key": KEY, "items": entries, "typed": typed, "types": names}
    answer = subprocess.run(["node", str(ROOT / "conformance" / "api.mjs")], input=json.dumps(plan).encode("utf-8"), capture_output=True, check=False)
    if answer.returncode != 0:
        sys.stderr.write(answer.stderr.decode("utf-8", "replace"))
        raise SystemExit("conformance: the TypeScript runner of the API part failed")
    return json.loads(answer.stdout)


# --- judgement -----------------------------------------------------------------------------------------------------


def normalized(raw: dict[str, Any]) -> dict[str, Any]:
    """A request as either SDK sent it, in one form: an API request by its route, query, headers and JSON body; any
    other by its address, headers and the digest of its bytes."""
    parts = urllib.parse.urlsplit(raw["url"])
    data = base64.b64decode(raw["body"]) if raw["body"] is not None else None
    headers = {name.lower(): value for name, value in raw["headers"].items()}
    if f"{parts.scheme}://{parts.netloc}" != BASE:
        return {"method": raw["method"], "url": raw["url"], "headers": headers, "sha256": None if data is None else sha256_bytes(data)}
    try:
        body = json.loads(data.decode("utf-8")) if data else None
    except (UnicodeDecodeError, ValueError):
        body = {"unreadable": base64.b64encode(data or b"").decode("ascii")}
    return {
        "method": raw["method"],
        "path": urllib.parse.unquote(parts.path),
        "query": dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True)),
        "auth": headers.get("authorization"),
        "content_type": headers.get("content-type"),
        "headers": {name: value for name, value in headers.items() if name not in TRANSPORT_HEADERS},
        "body": body,
    }


def request_problems(document: Document, sent: dict[str, Any], *, as_sent: bool = True) -> list[str]:
    """Why an API request is not one the document admits, or nothing. ``as_sent=False`` judges a request as an item
    states it: its route, parameters and body, without the credential and media type a client adds."""
    route = document.route_of(sent["method"], sent["path"])
    if route is None:
        return [f"the document states no {sent['method']} {sent['path']}"]
    operation = document.operations[route]
    found: list[str] = []
    wants_key = bool(operation.get("security"))
    if as_sent and wants_key and sent.get("auth") != f"Bearer {KEY}":
        found.append(f"{route} takes an API key as a Bearer token, and none was sent")
    if as_sent and not wants_key and sent.get("auth") is not None:
        found.append(f"{route} takes no credential, and the API key was sent")
    parameters = document.parameters(route)
    for where, given in (("query", sent["query"]), ("header", sent["headers"])):
        for name, value in given.items():
            stated = parameters.get((where, name.lower()))
            if stated is None:
                found.append(f"{route} states no {where} parameter {name}")
                continue
            pointer, _ = stated
            kind = document.at(pointer).get("type")
            try:
                typed: Any = int(value) if kind == "integer" else float(value) if kind == "number" else value
            except ValueError:
                typed = value
            found += [f"{where} {name}: {problem}" for problem in document.problems(pointer, typed)]
    for (where, name), (_, parameter) in parameters.items():
        given = sent["query"] if where == "query" else sent["headers"] if where == "header" else None
        if parameter.get("required") and given is not None and name not in {key.lower() for key in given}:
            found.append(f"{route} requires the {where} parameter {name}")
    pointer = document.body_pointer(route)
    if pointer is None:
        if sent["body"] is not None:
            found.append(f"{route} takes no body, and one was sent")
    elif sent["body"] is None:
        found.append(f"{route} takes a JSON body, and none was sent")
    else:
        if as_sent and (sent.get("content_type") or "").split(";")[0].strip() != "application/json":
            found.append(f"{route} takes application/json, sent as {sent.get('content_type')}")
        found += [f"body {problem}" for problem in document.problems(pointer, sent["body"])]
    return found


def stated_problems(document: Document, entry: dict[str, Any]) -> list[str]:
    """Why the requests an item states are not ones the API takes, or nothing: an item the API admits."""
    return [problem for stated in entry["sends"] for problem in request_problems(document, stated, as_sent=False)]


def covers(expected: Any, got: Any, where: str = "") -> list[str]:
    """Where ``got`` does not carry ``expected``: every member of every object at its own name, every item of every list."""
    if isinstance(expected, dict):
        if not isinstance(got, dict):
            return [f"{where or '(answer)'}: read as {type(got).__name__}, not an object"]
        found = []
        for name, value in expected.items():
            if name not in got:
                found.append(f"{where}{name}: not read")
            else:
                found += covers(value, got[name], f"{where}{name}.")
        return found
    if isinstance(expected, list):
        if not isinstance(got, list) or len(got) != len(expected):
            return [f"{where or '(answer)'}: read as {got!r}"]
        return [problem for index, value in enumerate(expected) for problem in covers(value, got[index], f"{where}{index}.")]
    if isinstance(expected, bool) or expected is None or isinstance(got, bool):
        return [] if got is expected or got == expected and type(got) is type(expected) else [f"{where.rstrip('.')}: read as {got!r}, stated {expected!r}"]
    return [] if got == expected else [f"{where.rstrip('.')}: read as {got!r}, stated {expected!r}"]


def judge(document: Document, entry: dict[str, Any], seen: dict[str, dict[str, Any]], typed: list[str]) -> list[str]:
    """Why an item does not hold, in either SDK, or nothing."""
    label = entry["id"]
    found: list[str] = []
    refused_by_api = stated_problems(document, entry)
    admitted = not refused_by_api
    for route, (status, body) in entry["answers"].items():
        pointer = document.answer_pointer(route, status) if route in document.operations else None
        if pointer is None:
            found.append(f"{label}: the document states no answer {status} to {route}")
        else:
            found += [f"{label}: its answer {status} to {route} is not one the document states: {problem}" for problem in document.problems(pointer, body)]
    if not admitted and not entry["checked"]:
        return found + [f"{label}: the request it states is not one the API takes ({'; '.join(refused_by_api)}): the API changed, or the item is wrong"]

    sent = {language: [normalized(raw) for raw in outcome["sent"]] for language, outcome in seen.items()}
    if sent["Python"] != sent["TypeScript"]:
        found.append(f"{label}: the SDKs sent other requests: Python {sent['Python']}, TypeScript {sent['TypeScript']}")
    for language, outcome in seen.items():
        if not admitted:
            if not outcome["refused"]:
                found.append(f"{label} {language}: the API refuses it ({'; '.join(refused_by_api)}), and it was not said before sending ({outcome['raised'] or 'sent'})")
            continue
        if outcome["refused"]:
            found.append(f"{label} {language}: refused before sending what the API takes")
            continue
        api_sent = [request for request in sent[language] if "path" in request]
        expected = [{**stated, "headers": {name.lower(): value for name, value in stated["headers"].items()}} for stated in entry["sends"]]
        shown = [{name: request[name] for name in ("method", "path", "query", "headers", "body")} for request in api_sent]
        if shown != expected:
            found.append(f"{label} {language}: sent {shown}, not {expected}")
        for request in api_sent:
            found += [f"{label} {language}: {problem}" for problem in request_problems(document, request)]
        links = {answer[1]["upload_url"]: answer[1]["upload_headers"] for route, answer in entry["answers"].items() if route == "POST /v1/uploads"}
        for request in [request for request in sent[language] if "url" in request]:
            if request["url"] not in links or request["method"] != "PUT":
                found.append(f"{label} {language}: sent {request['method']} {request['url']}, no address the API handed out")
            elif request["headers"] != {name.lower(): value for name, value in links[request["url"]].items()}:
                found.append(f"{label} {language}: the upload went out with {request['headers']}, not the signed {links[request['url']]} alone")
        refused_with = next((answer for answer in entry["answers"].values() if answer[0] >= 400), None)
        if refused_with is not None:
            _, body = refused_with
            raised = outcome["raised"] or {}
            wanted = {name: body.get(name) for name in typed}
            if (raised.get("class"), raised.get("code")) != ("PaymentRequiredError", body["error"]) or covers(wanted, raised.get("typed")):
                found.append(f"{label} {language}: raised {outcome['raised']}, not PaymentRequiredError {body['error']} with {wanted}")
            continue
        if outcome["raised"] is not None:
            found.append(f"{label} {language}: raised {outcome['raised']}")
            continue
        last = api_sent[-1] if api_sent else None
        route = document.route_of(last["method"], last["path"]) if last else None
        if route not in READS:
            found.append(f"{label}: no reading is stated for {route}: decide how the SDKs hand its answer back (READS)")
            continue
        found += [f"{label} {language}: {problem}" for problem in covers(READS[route](entry["answers"][route][1]), outcome["result"])]
    return found


def coverage(document: Document, entries: list[dict[str, Any]], admitted: set[str]) -> list[str]:
    """What the items leave out: an operation never called, a member or parameter never sent, a member never read."""
    found: list[str] = []
    called: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        if entry["id"] not in admitted:
            continue
        for stated in entry["sends"]:
            route = document.route_of(stated["method"], stated["path"])
            if route is not None:
                called.setdefault(route, []).append(stated)
    for route in document.operations:
        if route not in called:
            found.append(f"{route}: no item calls it: run it, or decide that no SDK calls it")
            continue
        pointer = document.body_pointer(route)
        if pointer is not None:
            sent = {member for stated in called[route] for member in (stated["body"] or {})}
            for member in sorted(document.members(pointer) - sent):
                if (route, member) not in NOT_SENT:
                    found.append(f"{route}: no item sends {member}: send it, or say why no SDK does (NOT_SENT)")
        for (where, name), _ in document.parameters(route).items():
            if where in ("query", "header") and not any(name in {key.lower() for key in stated[where if where == "query" else "headers"]} for stated in called[route]):
                found.append(f"{route}: no item sends the {where} parameter {name}")
    # Every object some answer carries at each place, read member by member.
    for place in COVERED:
        pointer = document.place(place)
        if pointer is None:
            found.append(f"{' '.join(map(str, place))}: the document states no such answer any more")
            continue
        route, status, *members = place
        objects = [body for entry in entries for answered, (given, body) in entry["answers"].items() if answered == route and given == status]
        for member in members:
            objects = [found_object[member] for found_object in objects if isinstance(found_object, dict) and isinstance(found_object.get(member), dict)]
        read = {member for found_object in objects for member in found_object}
        for member in sorted(document.members(pointer) - read):
            found.append(f"{' '.join(map(str, place))}: no answer here carries {member}, so no SDK is held to read it: add it to one")
    return found


def snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def types(document: Document, typescript: dict[str, Any]) -> list[str]:
    """Where an SDK's answer types, or its 402 error, do not state what the document states."""
    found: list[str] = []
    declared = typescript["types"]
    for python_name, (ts_name, places) in TYPES.items():
        pointers = [document.place(place) for place in places]
        if None in pointers:
            found.append(f"{python_name}: the document no longer answers at {[place for place, pointer in zip(places, pointers) if pointer is None]}")
            continue
        stated = set().union(*(document.members(pointer) for pointer in pointers)) - {member for (owner, member) in NOT_TYPED if owner == python_name}
        python_members = {field.name for field in fields(getattr(milliframe, python_name))}
        ts_members = set(declared.get(ts_name) or {})
        if not ts_members:
            found.append(f"TypeScript exports no {ts_name}")
        for language, members in (("Python", python_members), ("TypeScript", ts_members)):
            for member in sorted(members - stated):
                if (python_name, member) not in SDK_ONLY and ("*", member) not in SDK_ONLY:
                    found.append(f"{language} {python_name}.{member}: the document states no such member: drop it, or say why (SDK_ONLY)")
            for member in sorted(stated - members):
                found.append(f"{language} {python_name} does not carry {member}, which the document states")
        for member, shape in sorted((declared.get(ts_name) or {}).items()):
            values = shape.get("values")
            if values is None or member not in stated:
                continue
            pointer = next(f"{pointer}/properties/{member}" for pointer in pointers if member in document.members(pointer))
            closed = document.closed_set(pointer)
            if closed is None or sorted(map(str, closed)) != sorted(values):
                found.append(f"TypeScript {ts_name}.{member} is {' | '.join(values)}; the document states {closed if closed is not None else 'no closed set'}")
    refusal = document.place(REFUSAL)
    codes = (document.closed_set(f"{refusal}/properties/error") if refusal else None) or []
    for code in PAYMENT_CODES:
        if code not in codes:
            found.append(f"PAYMENT_CODES names {code}, which is no refusal code of the document any more")
    added = set().union(*(refusal_members(document, code) for code in PAYMENT_CODES))
    error = set(declared.get("PaymentRequiredError") or {}) - set(declared.get("ApiError") or {})
    for language, members in (("Python", set(python_typed_members())), ("TypeScript", {snake(name) for name in error})):
        for member in sorted(members - added):
            found.append(f"{language} PaymentRequiredError types {member}, which none of {', '.join(PAYMENT_CODES)} adds")
        for member in sorted(added - members):
            found.append(f"{language} PaymentRequiredError does not type {member}, which a 402 refusal adds")
    return found


def methods(typescript: dict[str, Any], entries: list[dict[str, Any]]) -> list[str]:
    """Every public method of either client, run here or said to send the Cloud API nothing of its own."""
    found: list[str] = []
    calls = {entry["call"] for entry in entries}
    python_public = {name for name in dir(Client) if not name.startswith("_")}
    ts_public = set(typescript["methods"])
    known_python = {python for python, _ in METHODS} | {python for python, _ in NO_API_REQUEST}
    known_ts = {ts for _, ts in METHODS} | {ts for _, ts in NO_API_REQUEST if ts is not None}
    found += [f"Python Client.{name}: run no item, and say nothing of it (METHODS, NO_API_REQUEST)" for name in sorted(python_public - known_python)]
    found += [f"TypeScript MilliframeClient.{name}: run no item, and say nothing of it (METHODS, NO_API_REQUEST)" for name in sorted(ts_public - known_ts)]
    found += [f"Python Client has no {name} any more: drop it from METHODS / NO_API_REQUEST" for name in sorted(known_python - python_public)]
    found += [f"TypeScript MilliframeClient has no {name} any more: drop it from METHODS / NO_API_REQUEST" for name in sorted(known_ts - ts_public)]
    found += [f"METHODS runs {(python, ts)} by {call}, which no item calls" for (python, ts), call in METHODS.items() if call not in calls]
    return found


def run(document_path: Path) -> tuple[list[str], list[str]]:
    """The API part: what it ran, line by line, and every failure."""
    document = Document(json.loads(document_path.read_text(encoding="utf-8")))
    entries, unmade = items(document)
    typed = python_typed_members()
    typescript = run_typescript(entries, typed)
    failures = list(unmade)
    if len({entry["id"] for entry in entries}) != len(entries):
        failures.append("two items share an id")
    admitted = {entry["id"] for entry in entries if not stated_problems(document, entry)}
    counts = {"sent": 0, "refused": 0, "raised": 0}
    for entry in entries:
        python_seen = run_python(document, entry, typed)
        ts_seen = typescript["items"].get(entry["id"])
        if ts_seen is None:
            failures.append(f"{entry['id']}: not run in TypeScript")
            continue
        found = judge(document, entry, {"Python": python_seen, "TypeScript": ts_seen}, typed)
        failures += found
        if not found:
            counts["refused" if entry["id"] not in admitted else "raised" if python_seen["raised"] else "sent"] += 1
    failures += coverage(document, entries, admitted)
    failures += types(document, typescript)
    failures += methods(typescript, entries)
    digest = "sha256:" + hashlib.sha256(document_path.read_bytes()).hexdigest()
    lines = [
        f"api: {DOCUMENT} {digest}",
        f"api: {len(document.operations)} /v1 operations, {len(entries)} items: {counts['sent']} sent as stated and read whole, "
        f"{counts['refused']} said before sending, {counts['raised']} refusals read",
        f"api: {len(TYPES)} answer types and PaymentRequiredError held to the document in both SDKs",
    ]
    return lines, failures
