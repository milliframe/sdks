#!/usr/bin/env python3
"""Hold both SDKs to Milliframe's contracts, read where they are mounted and never copied here.

    MILLIFRAME_META_DIR=/path/to/meta MILLIFRAME_MODELS_DIR=/path/to/models python3 conformance/run.py

The contracts, fixtures and signing vectors stay outside this public repository: this script reads the scoped
manifests that list them (``<meta>/contracts/contract-manifests/sdks.json`` and
``<models>/generated/pack-contract-manifests/sdks.json``, both ``mode: conformance_only``), checks every listed file
against its SHA-256, and runs every fixture and vector through the Python SDK in this process and the TypeScript SDK
(``typescript/dist``, built beforehand) in a Node.js subprocess. It writes nothing.

Each item gets one expectation, and the two SDKs must reach the same outcome on it:

* ``accept``: an accepted document parses and verifies (digests, request, what it says), a known answer is reproduced
  byte for byte, and a replayed exchange is sent and read as the contract states it;
* ``reject``: a refused document is refused, and for the reason the contract names (one of the problem codes the rule
  maps to);
* ``refuse-to-send``: a request the contract refuses is refused by the client before anything is sent;
* ``held-elsewhere``: the refusal is the runtime's or the pack's to make (a pack's own verdict mapping, a signature
  the SDK cannot check without the key, a record's shape): run and reported, never required of the SDK;
* ``out-of-scope``: a contract the SDK does not speak (the Console's session routes, licences, release documents,
  pack answers and options): counted, its file checked, nothing run.

A refused fixture of a contract the SDK verifies that no rule below classifies fails the run: a new kind of refusal
needs a decision, never a silent pass. Exit status: 0 all held, 1 something did not, 2 not mounted.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))

import milliframe  # noqa: E402
from milliframe import (  # noqa: E402
    ApiError,
    BatchJob,
    Client,
    CustodyReceipt,
    InferenceEvent,
    ValidationError,
    canonical_json,
    compute_custody_digest,
    compute_params_sha256,
    semantic_problems,
    sha256_bytes,
    verify_custody_digest,
)

if Path(milliframe.__file__).resolve().parent != ROOT / "python" / "src" / "milliframe":
    raise SystemExit(f"conformance: imported milliframe from {milliframe.__file__}, not from this checkout")

ACCEPT, REJECT, REFUSE_TO_SEND, HELD_ELSEWHERE, OUT_OF_SCOPE = (
    "accept",
    "reject",
    "refuse-to-send",
    "held-elsewhere",
    "out-of-scope",
)

#: The contracts whose documents the SDK verifies itself.
VERIFIED = {"inference-event.v1": "event", "batch-job.v1": "job", "custody-receipt.v1": "receipt"}

#: What the SDK must say about a refused document, by the rule that refuses it (the instance path and keyword, or the
#: invariant the contract names): at least one of these codes.
SDK_HELD: list[tuple[str, frozenset[str]]] = [
    (r"^ok: const$", frozenset({"ok_contradicts_verdict"})),
    (r"^custody/outputs_sha256: required$", frozenset({"result_unbound"})),
    (r"(^|/)signing_key_id: (not|pattern)$", frozenset({"key_family"})),
    (r"(^|/)signer_kind: (const|enum)$", frozenset({"signer_boundary"})),
    (r"^invariant: custody\.outputs_sha256\.result is not the hash", frozenset({"result_mismatch"})),
    (r"^invariant: custody: the digest does not bind", frozenset({"digest_mismatch"})),
    (r"^invariant: custody\.params_sha256 is not the hash", frozenset({"request_mismatch"})),
    (r"^invariant: model_versions keys .* != models keys", frozenset({"versions_mismatch"})),
    (r"^invariant: model_options keys .* not in models", frozenset({"options_for_absent_pack"})),
    (
        r"^invariant: custody\.outputs_sha256\.[a-z0-9_-]+ is the digest of the output handed on",
        frozenset({"refusal_binds_output", "input_as_output"}),
    ),
]
#: Refusals that are not the SDK's to make, and whose they are.
ELSEWHERE: list[tuple[str, str]] = [
    (r"^invariant: fused_verdict \S+ is not what models\.", "the pack's own verdict mapping (the runtime's alone)"),
    (r"^invariant: models\.\S+ is no \S+ document", "the pack's answer contract"),
    (r"^invariant: unavailable_modalities names", "the pack's answer contract"),
    (r"^invariant: model_options\.\S+ does not fit", "the pack's options contract"),
    (r"^output_ttl_sec: maximum$", "a job record's own bounds (the SDK holds a request's)"),
    (r"^model_options/\S+: not$", "the Cloud's rule against local files in a job record"),
]
#: The routes the SDK calls (an API key's); the others take the Console's session alone.
SDK_ROUTES = {
    "GET /v1/status",
    "POST /v1/uploads",
    "POST /v1/quotes",
    "POST /v1/analyze",
    "GET /v1/jobs",
    "GET /v1/jobs/{job_id}",
    "GET /v1/jobs/{job_id}/receipt",
}
#: The error class each SDK raises for an HTTP status (both SDKs map statuses alike).
ERROR_CLASSES = {
    400: "ValidationError",
    401: "AuthenticationError",
    402: "PaymentRequiredError",
    403: "PermissionDeniedError",
    404: "NotFoundError",
    409: "ConflictError",
    422: "ValidationError",
    429: "RateLimitError",
    503: "ServiceUnavailableError",
}
#: A receipt vector's refusal, by what it is refused for.
VECTOR_REFUSALS = {
    "digest": (REJECT, frozenset({"digest_mismatch"})),
    "form": (REJECT, frozenset({"receipt_malformed"})),
    "binding": (REJECT, frozenset({"receipt_binding"})),
    "signature": (HELD_ELSEWHERE, "a signature, checked with the signer's public key by the runtime"),
    "small_order": (HELD_ELSEWHERE, "a signature, checked with the signer's public key by the runtime"),
}
#: The README table of the refused universal fixtures: the file, the contract and the rule that refuses it.
REFUSED_ROW = re.compile(
    r"^\| \[fixtures/refused/([a-z0-9_]+\.json)\]\([^)]*\) \| `([a-z-]+\.v[0-9]+(?:#/\$defs/[A-Za-z_]+)?)` \| `([^`]+)` \|"
)


def usage(message: str) -> None:
    print(f"conformance: {message}", file=sys.stderr)
    print(
        "  Mount the private checkouts and name them, for example:\n"
        "    MILLIFRAME_META_DIR=/path/to/meta MILLIFRAME_MODELS_DIR=/path/to/models make conformance\n"
        "  Nothing of theirs is copied here; `make audit` needs neither.",
        file=sys.stderr,
    )
    raise SystemExit(2)


def mounted() -> tuple[Path, Path]:
    named = {name: os.environ.get(name, "").strip() for name in ("MILLIFRAME_META_DIR", "MILLIFRAME_MODELS_DIR")}
    missing = [name for name, value in named.items() if not value]
    if missing:
        usage(f"{' and '.join(missing)} not set: the contracts are not mounted")
    meta, models = (Path(named[name]).expanduser().resolve() for name in named)
    for path in (meta / "contracts" / "contract-manifests" / "sdks.json", models / "generated" / "pack-contract-manifests" / "sdks.json"):
        if not path.is_file():
            usage(f"{path} is not there: is the checkout mounted at that path?")
    for path in (meta, models):
        if path == ROOT or ROOT in path.parents:
            usage(f"{path} is inside this repository: the contracts are read where they live, never from here")
    return meta, models


def digest_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


class Plan:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.failures: list[str] = []

    def add(self, item_id: str, kind: str, expect: str, **extra: Any) -> None:
        self.items.append({"id": item_id, "kind": kind, "expect": expect, **extra})


def classify(rule: str) -> tuple[str, Any]:
    for pattern, codes in SDK_HELD:
        if re.search(pattern, rule):
            return REJECT, codes
    for pattern, whose in ELSEWHERE:
        if re.search(pattern, rule):
            return HELD_ELSEWHERE, whose
    return "unclassified", None


def build_plan(meta: Path, models: Path) -> Plan:
    plan = Plan()
    contracts = meta / "contracts"
    meta_manifest_path = contracts / "contract-manifests" / "sdks.json"
    pack_manifest_path = models / "generated" / "pack-contract-manifests" / "sdks.json"
    meta_manifest = json.loads(meta_manifest_path.read_text(encoding="utf-8"))
    pack_manifest = json.loads(pack_manifest_path.read_text(encoding="utf-8"))
    for label, manifest in (("meta", meta_manifest), ("models", pack_manifest)):
        if manifest.get("mode") != "conformance_only" or manifest.get("repo") != "sdks":
            plan.failures.append(f"{label} manifest is not the sdks conformance_only manifest")

    # Every file a manifest lists is the one it names, byte for byte.
    listed: list[tuple[str, Path, str]] = []
    for entry in meta_manifest.get("consumes", []) + meta_manifest.get("produces", []) + meta_manifest.get("fixtures", []):
        listed.append((f"meta:{entry['file']}", contracts / entry["file"], entry["sha256"]))
    for entry in pack_manifest.get("consumes", []) + pack_manifest.get("produces", []) + pack_manifest.get("fixtures", []):
        listed.append((f"models:{entry['file']}", models / entry["file"], entry["sha256"]))
    checked = set()
    for item_id, path, expected in listed:
        if item_id in checked:
            continue
        checked.add(item_id)
        if not path.is_file():
            plan.failures.append(f"{item_id}: listed in its manifest and missing")
        elif digest_of(path) != expected:
            plan.failures.append(f"{item_id}: its SHA-256 is not the one its manifest states")
    plan.integrity_checked = len(checked)  # type: ignore[attr-defined]

    # The rules of the refused universal fixtures, as the contracts' README states them.
    readme = contracts / "README.md"
    rules: dict[str, str] = {}
    if readme.is_file():
        for line in readme.read_text(encoding="utf-8").splitlines():
            row = REFUSED_ROW.match(line)
            if row:
                rules[row.group(1)] = row.group(3)

    for entry in meta_manifest.get("fixtures", []):
        path = contracts / entry["file"]
        contract = entry["contract"]
        item_id = f"meta:{entry['file']}"
        if contract in VERIFIED:
            if entry["expect"] == "accepted":
                plan.add(item_id, VERIFIED[contract], ACCEPT, path=str(path))
            else:
                rule = rules.get(Path(entry["file"]).name)
                if rule is None:
                    plan.failures.append(f"{item_id}: no rule for it in {readme}")
                    continue
                expect, detail = classify(rule)
                plan.add(item_id, VERIFIED[contract], expect, path=str(path), rule=rule, codes=sorted(detail) if expect == REJECT else None, whose=detail if expect == HELD_ELSEWHERE else None)
        elif contract == "console-api.v1":
            exchange = json.loads(path.read_text(encoding="utf-8"))
            route = exchange.get("route")
            rule = rules.get(Path(entry["file"]).name) if entry["expect"] == "refused" else None
            if route not in SDK_ROUTES:
                plan.add(item_id, "console", OUT_OF_SCOPE, why="a Console route: it takes the session cookie, never an API key")
            elif entry["expect"] == "accepted":
                status = exchange.get("status")
                response = exchange.get("response")
                if isinstance(status, int) and status >= 400 and isinstance(response, dict):
                    # An accepted refusal is read as the error class its status maps to, with its code.
                    raises = f"raised:{ERROR_CLASSES.get(status, 'ApiError')}:{response.get('error')}"
                    plan.add(item_id, "console", ACCEPT, path=str(path), raises=raises)
                else:
                    plan.add(item_id, "console", ACCEPT, path=str(path))
            elif rule is not None and rule.startswith("request/"):
                plan.add(item_id, "console", REFUSE_TO_SEND, path=str(path), rule=rule)
            else:
                plan.add(item_id, "console", HELD_ELSEWHERE, path=str(path), rule=rule, whose="the API's answers (the SDK reads them leniently)")
        else:
            plan.add(item_id, "contract", OUT_OF_SCOPE, why=f"{contract}: no part of the SDK reads it")

    for entry in pack_manifest.get("fixtures", []):
        path = models / entry["file"]
        envelope = entry.get("envelope")
        item_id = f"models:{entry['file']}"
        if envelope in VERIFIED:
            if entry["expect"] == "accepted":
                plan.add(item_id, VERIFIED[envelope], ACCEPT, path=str(path))
            else:
                expect, detail = classify(entry.get("refused_by", ""))
                plan.add(item_id, VERIFIED[envelope], expect, path=str(path), rule=entry.get("refused_by"), codes=sorted(detail) if expect == REJECT else None, whose=detail if expect == HELD_ELSEWHERE else None)
        else:
            plan.add(item_id, "pack", OUT_OF_SCOPE, why=f"{entry['pack']} {entry['target']}: the pack's own contract, held by the runtime")

    vectors_path = contracts / "signing-vectors.v1.json"
    if not vectors_path.is_file():
        plan.failures.append("signing-vectors.v1.json is not mounted")
        return plan
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    # Each side reads a vector from the file itself (TypeScript with its own lossless reader), by family and place.
    where = {"path": str(vectors_path)}
    for index, vector in enumerate(vectors.get("receipts", [])):
        plan.add(f"vectors:receipts/{vector['name']}", "receipt_vector", ACCEPT, vector=vector, source={**where, "family": "receipts", "index": index})
    for index, vector in enumerate(vectors.get("refused_receipts", [])):
        reason = vector.get("refused_for")
        if reason == "family":
            # A key named in a reserved family is refused from its name; a customer key named by another key's
            # fingerprint is refused only by one holding the key.
            expect, detail = (REJECT, frozenset({"key_family"})) if vector.get("schema_refuses") else (HELD_ELSEWHERE, "a key's fingerprint, checked with the key by the runtime")
        elif reason in VECTOR_REFUSALS:
            expect, detail = VECTOR_REFUSALS[reason]
        else:
            plan.failures.append(f"vectors:refused_receipts/{vector['name']}: refused for {reason!r}, which no rule here classifies")
            continue
        plan.add(
            f"vectors:refused_receipts/{vector['name']}",
            "receipt_vector",
            expect,
            vector=vector,
            source={**where, "family": "refused_receipts", "index": index},
            rule=f"refused_for: {reason}",
            codes=sorted(detail) if expect == REJECT else None,
            whose=detail if expect == HELD_ELSEWHERE else None,
        )
    for index, vector in enumerate(vectors.get("params", [])):
        plan.add(f"vectors:params/{index}", "params_vector", ACCEPT, vector=vector, source={**where, "family": "params", "index": index})
    for family in ("licenses", "refused_licenses", "release_documents", "refused_release_documents"):
        for vector in vectors.get(family, []):
            plan.add(f"vectors:{family}/{vector.get('name')}", "vector", OUT_OF_SCOPE, why="no part of the SDK reads it")
    # Every fixture and every vector is one item, and none is dropped on the way.
    listed_vectors = sum(len(value) for value in vectors.values() if isinstance(value, list))
    plan.sources = (len(meta_manifest.get("fixtures", [])), len(pack_manifest.get("fixtures", [])), listed_vectors)  # type: ignore[attr-defined]
    if len(plan.items) != sum(plan.sources):  # type: ignore[attr-defined]
        plan.failures.append(f"{len(plan.items)} items planned for {sum(plan.sources)} fixtures and vectors listed")  # type: ignore[attr-defined]
    return plan


# --- the Python SDK ------------------------------------------------------------------------------------------


def outcome(accepted: bool, codes: Any = (), **checks: bool) -> dict[str, Any]:
    return {"accepted": bool(accepted), "codes": sorted(set(codes)), "checks": dict(sorted(checks.items()))}


def verify_document(kind: str, doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        return outcome(False, ["unreadable"])
    parse = {"event": InferenceEvent.from_dict, "job": BatchJob.from_dict, "receipt": CustodyReceipt.from_dict}[kind]
    try:
        parse(doc)
    except (KeyError, TypeError, ValueError):
        return outcome(False, ["unreadable"])
    if kind != "receipt" and doc.get("custody") is None:
        codes = [problem.code for problem in semantic_problems(doc)]
        return outcome(not codes, codes)
    check = verify_custody_digest(doc)
    return outcome(check.ok, check.codes)


def receipt_vector(vector: dict[str, Any]) -> dict[str, Any]:
    receipt = vector["receipt"]
    checks: dict[str, bool] = {}
    if vector.get("custody_payload") is not None:
        payload = {"schema": "milliframe.custody.v1", **{member: receipt.get(member) for member in milliframe.verification.DIGEST_MEMBERS}}
        checks["payload_text"] = canonical_json(payload).decode("utf-8") == vector["custody_payload"]
        checks["digest"] = compute_custody_digest(receipt) == receipt.get("digest_sha256")
    if vector.get("statement") is not None:
        statement = {
            "digest_sha256": receipt.get("digest_sha256"),
            "schema": "milliframe.receipt.v1",
            "signed_at_utc": receipt.get("signed_at_utc"),
            "signer_kind": receipt.get("signer_kind"),
            "signing_key_id": receipt.get("signing_key_id"),
        }
        checks["statement_text"] = canonical_json(statement).decode("utf-8") == vector["statement"]
    check = verify_custody_digest(receipt)
    return outcome(check.ok, check.codes, **checks)


def params_vector(vector: dict[str, Any]) -> dict[str, Any]:
    stated = compute_params_sha256(vector["models"], model_options=vector["model_options"], output=vector["output"], mode=vector["mode"])
    return outcome(True, (), params=stated == vector["params_sha256"])


def _dropped(body: Any) -> Any:
    """A request body without the members it leaves unsaid (null, an empty options map)."""
    return {name: value for name, value in body.items() if value is not None and not (name == "model_options" and value == {})}


def normalized_request(route: str, body: Any) -> Any:
    """A request as the API reads it: an analyze request's packs as ids with their pins apart, output both by default."""
    if not isinstance(body, dict):
        return body
    body = _dropped(body)
    if route == "POST /v1/analyze":
        entries = body.pop("models", None) or ([body["model"]] if "model" in body else [])
        body.pop("model", None)
        versions = dict(body.pop("model_versions", None) or {})
        ids = []
        for entry in entries:
            name, _, pin = str(entry).partition("@")
            ids.append(name)
            if pin:
                versions[name] = pin
        body["models"] = ids
        if versions:
            body["model_versions"] = versions
        body.setdefault("output", "both")
    return body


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


def console_call(client: Client, route: str, request: Any) -> Callable[[], Any]:
    request = request if isinstance(request, dict) else {}
    if route == "GET /v1/status":
        return client.status
    if route == "POST /v1/uploads":
        return lambda: client.create_upload(filename=request.get("filename"), size_bytes=request.get("size_bytes"), content_type=request.get("content_type"))
    if route == "POST /v1/quotes":
        return lambda: client.create_quote(
            request_id=request.get("request_id"),
            media_kind=request.get("media_kind"),
            models=request.get("models"),
            duration_sec=request.get("duration_sec"),
            source_fps=request.get("source_fps"),
            sandbox=request.get("sandbox"),
        )
    if route == "POST /v1/analyze":
        names = ("source_uri", "media_kind", "model_versions", "model_options", "preset", "output", "chunk_sec", "output_ttl_sec", "webhook_url", "max_duration_sec", "sandbox", "accept")
        arguments = {name: request[name] for name in names if request.get(name) is not None}
        if "models" in request:
            arguments["models"] = request["models"]
        elif "model" in request:
            arguments["model"] = request["model"]
        return lambda: client.create_job(**arguments)
    if route == "GET /v1/jobs/{job_id}/receipt":
        return lambda: client.get_receipt("job_0000000000conformance")
    if route == "GET /v1/jobs/{job_id}":
        return lambda: client.get_job("job_0000000000conformance")
    if route == "GET /v1/jobs":
        return lambda: client.list_jobs()
    raise KeyError(route)


def replay_console(exchange: dict[str, Any]) -> dict[str, Any]:
    route, status, response = exchange["route"], exchange["status"], exchange.get("response")
    sent: list[Any] = []

    def transport(request: Any, timeout: float | None = None) -> _Answer:
        sent.append(request)
        body = json.dumps(response).encode("utf-8")
        if 200 <= status < 300:
            return _Answer(body, status)
        raise urllib.error.HTTPError(request.full_url, status, "answer", {"Content-Type": "application/json"}, io.BytesIO(body))  # type: ignore[arg-type]

    with patch("urllib.request.urlopen", side_effect=transport):
        client = Client(api_key="conformance-key", base_url="https://api.example.invalid", max_retries=0)
        try:
            result = console_call(client, route, exchange.get("request"))()
        except ValidationError as err:
            if not sent:
                return outcome(False, ["refused_before_sending"])
            return outcome(False, [f"raised:{type(err).__name__}:{err.code}"])
        except ApiError as err:
            return outcome(False, [f"raised:{type(err).__name__}:{err.code}"])
        except milliframe.MilliframeError as err:
            return outcome(False, [f"raised:{type(err).__name__}"])
    checks: dict[str, bool] = {}
    if exchange.get("request") is not None:
        body = json.loads(sent[0].data) if sent and sent[0].data else None
        checks["sent_as_stated"] = normalized_request(route, body) == normalized_request(route, exchange["request"])
    if route == "GET /v1/jobs/{job_id}/receipt":
        check = verify_custody_digest(result)
        return outcome(check.ok, check.codes, **checks)
    if route == "POST /v1/analyze":
        checks["read"] = result.job_id == response["job"]["job_id"] and result.hold_usd == response.get("hold_usd")
        return outcome(True, [problem.code for problem in semantic_problems(result)], **checks)
    identity = {"GET /v1/status": "status", "POST /v1/uploads": "upload_id", "POST /v1/quotes": "quote_id"}.get(route)
    if identity is not None:
        checks["read"] = getattr(result, identity) == response[identity]
    return outcome(True, (), **checks)


def run_python(item: dict[str, Any]) -> dict[str, Any] | None:
    kind = item["kind"]
    if kind in ("event", "job", "receipt"):
        return verify_document(kind, json.loads(Path(item["path"]).read_text(encoding="utf-8")))
    if kind == "receipt_vector":
        return receipt_vector(item["vector"])
    if kind == "params_vector":
        return params_vector(item["vector"])
    if kind == "console" and "path" in item:
        return replay_console(json.loads(Path(item["path"]).read_text(encoding="utf-8")))
    return None


# --- the TypeScript SDK ----------------------------------------------------------------------------------------


def run_typescript(items: list[dict[str, Any]]) -> dict[str, Any]:
    dist = ROOT / "typescript" / "dist" / "index.js"
    if not dist.is_file():
        raise SystemExit("conformance: typescript/dist is not built (make conformance builds it)")
    # The plan without the vectors' contents: the runner reads each from its file.
    work = [{name: value for name, value in item.items() if name != "vector"} for item in items if item["expect"] != OUT_OF_SCOPE]
    answer = subprocess.run(
        ["node", str(ROOT / "conformance" / "run.mjs")],
        input=json.dumps(work).encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if answer.returncode != 0:
        sys.stderr.write(answer.stderr.decode("utf-8", "replace"))
        raise SystemExit("conformance: the TypeScript runner failed")
    return json.loads(answer.stdout)


# --- judgement -------------------------------------------------------------------------------------------------


def judge(item: dict[str, Any], seen: dict[str, Any]) -> str | None:
    """Why ``seen`` (one SDK's outcome) does not meet the item's expectation, or None."""
    expect = item["expect"]
    if expect == ACCEPT and item.get("raises"):
        return None if seen["codes"] == [item["raises"]] else f"read as {seen['codes'] or 'an answer'}, not {item['raises']}"
    if expect == ACCEPT:
        if not seen["accepted"]:
            return f"refused: {', '.join(seen['codes'])}"
        failed = [name for name, held in seen["checks"].items() if not held]
        return f"does not reproduce {', '.join(failed)}" if failed else None
    if expect == REJECT:
        if seen["accepted"]:
            return "admitted what the contract refuses"
        wanted = set(item["codes"])
        return None if wanted & set(seen["codes"]) else f"refused for {seen['codes']}, not for {sorted(wanted)}"
    if expect == REFUSE_TO_SEND:
        return None if seen["codes"] == ["refused_before_sending"] else f"sent it ({seen['codes'] or 'answered'})"
    return None


def main() -> int:
    meta, models = mounted()
    plan = build_plan(meta, models)
    unclassified = [item for item in plan.items if item["expect"] == "unclassified"]
    for item in unclassified:
        plan.failures.append(f"{item['id']}: no rule here says who refuses {item.get('rule')!r}: decide, then classify it")
    runnable = [item for item in plan.items if item["expect"] not in (OUT_OF_SCOPE, "unclassified")]
    typescript = run_typescript(runnable)

    counts: dict[str, int] = {}
    for item in plan.items:
        counts[item["expect"]] = counts.get(item["expect"], 0) + 1
        if item["expect"] in (OUT_OF_SCOPE, "unclassified"):
            continue
        python_seen = run_python(item)
        ts_seen = typescript.get(item["id"])
        if python_seen is None or ts_seen is None:
            plan.failures.append(f"{item['id']}: not run in {'Python' if python_seen is None else 'TypeScript'}")
            continue
        if python_seen != ts_seen:
            plan.failures.append(f"{item['id']}: Python {python_seen} and TypeScript {ts_seen} disagree")
        for language, seen in (("Python", python_seen), ("TypeScript", ts_seen)):
            why = judge(item, seen)
            if why is not None:
                plan.failures.append(f"{item['id']} [{item['expect']}] {language}: {why}" + (f" (rule {item.get('rule')!r})" if item.get("rule") else ""))
        if item["expect"] == HELD_ELSEWHERE:
            said = "refused" if not python_seen["accepted"] else "admitted"
            print(f"  held elsewhere: {item['id']}: {item.get('whose')}; the SDKs {said} it {python_seen['codes'] or ''}".rstrip())

    meta_manifest = meta / "contracts" / "contract-manifests" / "sdks.json"
    pack_manifest = models / "generated" / "pack-contract-manifests" / "sdks.json"
    print(f"manifests: {meta_manifest.name} {digest_of(meta_manifest)} (meta), {pack_manifest.name} {digest_of(pack_manifest)} (models)")
    print(f"files held to their manifest SHA-256: {plan.integrity_checked}")  # type: ignore[attr-defined]
    meta_fixtures, pack_fixtures, vector_count = getattr(plan, "sources", (0, 0, 0))
    print(f"items: {meta_fixtures} universal fixtures + {pack_fixtures} pack fixtures + {vector_count} signing vectors = {len(plan.items)}")
    print("items: " + ", ".join(f"{counts.get(name, 0)} {name}" for name in (ACCEPT, REJECT, REFUSE_TO_SEND, HELD_ELSEWHERE, OUT_OF_SCOPE, "unclassified")))
    if plan.failures:
        print(f"FAIL: conformance: {len(plan.failures)} problem(s):", file=sys.stderr)
        for failure in plan.failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    ran = sum(counts.get(name, 0) for name in (ACCEPT, REJECT, REFUSE_TO_SEND, HELD_ELSEWHERE))
    print(f"conformance ok: Python and TypeScript agree on all {ran} items run, and every expectation holds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
