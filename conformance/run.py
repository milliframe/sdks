#!/usr/bin/env python3
"""Hold both SDKs to Milliframe's contracts and to the Cloud API's own OpenAPI document, each read where it is mounted
and never copied here.

    MILLIFRAME_META_DIR=/path/to/meta MILLIFRAME_API_DIR=/path/to/api make conformance

Two parts, each run where its checkout is mounted:

* the contracts (``MILLIFRAME_META_DIR``): this script reads the scoped manifest that lists them
  (``<meta>/contracts/contract-manifests/sdks.json``, ``mode: conformance_only``: universal files below
  ``<meta>/contracts/``, and in its ``packs`` part the packs' files below ``<meta>/``), checks every listed file against
  its SHA-256, and runs every fixture and vector through the Python SDK in this process and the TypeScript SDK
  (``typescript/dist``, built beforehand) in a Node.js subprocess;
* the API (``MILLIFRAME_API_DIR``): every call both SDKs make of the Cloud API, and every answer they read, held to
  ``<api>/openapi.gen.json`` (``conformance/api.py``).

It writes nothing. In the contracts part each item gets one expectation, and the two SDKs must reach the same outcome
on it:

* ``accept``: an accepted document parses and verifies (digests, request, what it says), and a known answer is
  reproduced byte for byte;
* ``reject``: a refused document is refused, and for the reason the contract names (one of the problem codes the rule
  maps to);
* ``held-elsewhere``: the refusal is the runtime's or the pack's to make (a pack's own verdict mapping, a signature
  the SDK cannot check without the key, a record's shape): run and reported, never required of the SDK;
* ``out-of-scope``: a contract the SDK does not speak (licences, release documents, pack answers and options):
  counted, its file checked, nothing run.

A refused fixture of a contract the SDK verifies that no rule below classifies fails the run: a new kind of refusal
needs a decision, never a silent pass. Exit status: 0 all held, 1 something did not, 2 nothing mounted.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))

import milliframe  # noqa: E402
from milliframe import (  # noqa: E402
    BatchJob,
    CustodyReceipt,
    InferenceEvent,
    canonical_json,
    compute_custody_digest,
    compute_params_sha256,
    semantic_problems,
    sha256_bytes,
    verify_custody_digest,
)

if Path(milliframe.__file__).resolve().parent != ROOT / "python" / "src" / "milliframe":
    raise SystemExit(f"conformance: imported milliframe from {milliframe.__file__}, not from this checkout")

ACCEPT, REJECT, HELD_ELSEWHERE, OUT_OF_SCOPE = ("accept", "reject", "held-elsewhere", "out-of-scope")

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
        "    MILLIFRAME_META_DIR=/path/to/meta MILLIFRAME_API_DIR=/path/to/api make conformance\n"
        "  Nothing of them is copied here; `make audit` needs neither.",
        file=sys.stderr,
    )
    raise SystemExit(2)


def mounted() -> Path | None:
    """The meta checkout where ``MILLIFRAME_META_DIR`` names it, or None where it is not set."""
    named = os.environ.get("MILLIFRAME_META_DIR", "").strip()
    if not named:
        return None
    meta = Path(named).expanduser().resolve()
    manifest = meta / "contracts" / "contract-manifests" / "sdks.json"
    if not manifest.is_file():
        usage(f"{manifest} is not there: is the checkout mounted at that path?")
    if meta == ROOT or ROOT in meta.parents:
        usage(f"{meta} is inside this repository: the contracts are read where they live, never from here")
    return meta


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


def build_plan(meta: Path) -> Plan:
    plan = Plan()
    contracts = meta / "contracts"
    manifest = json.loads((contracts / "contract-manifests" / "sdks.json").read_text(encoding="utf-8"))
    if manifest.get("mode") != "conformance_only" or manifest.get("repo") != "sdks":
        plan.failures.append("meta's manifest is not the sdks conformance_only manifest")
    packs = manifest.get("packs")
    if not isinstance(packs, dict):
        plan.failures.append("meta's manifest has no packs part")
        packs = {}

    # Every file the manifest lists is the one it names, byte for byte.
    listed: list[tuple[str, Path, str]] = []
    for entry in manifest.get("consumes", []) + manifest.get("produces", []) + manifest.get("fixtures", []):
        listed.append((f"meta:{entry['file']}", contracts / entry["file"], entry["sha256"]))
    for entry in packs.get("consumes", []) + packs.get("produces", []) + packs.get("fixtures", []):
        listed.append((f"packs:{entry['file']}", meta / entry["file"], entry["sha256"]))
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

    for entry in manifest.get("fixtures", []):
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
        else:
            plan.add(item_id, "contract", OUT_OF_SCOPE, why=f"{contract}: no part of the SDK reads it")

    for entry in packs.get("fixtures", []):
        path = meta / entry["file"]
        envelope = entry.get("envelope")
        item_id = f"packs:{entry['file']}"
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
    plan.sources = (len(manifest.get("fixtures", [])), len(packs.get("fixtures", [])), listed_vectors)  # type: ignore[attr-defined]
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


def run_python(item: dict[str, Any]) -> dict[str, Any] | None:
    kind = item["kind"]
    if kind in ("event", "job", "receipt"):
        return verify_document(kind, json.loads(Path(item["path"]).read_text(encoding="utf-8")))
    if kind == "receipt_vector":
        return receipt_vector(item["vector"])
    if kind == "params_vector":
        return params_vector(item["vector"])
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
    return None


def contracts(meta: Path) -> tuple[list[str], list[str]]:
    """The contracts part: what it ran, line by line, and every failure."""
    plan = build_plan(meta)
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

    manifest = meta / "contracts" / "contract-manifests" / "sdks.json"
    meta_fixtures, pack_fixtures, vector_count = getattr(plan, "sources", (0, 0, 0))
    ran = sum(counts.get(name, 0) for name in (ACCEPT, REJECT, HELD_ELSEWHERE))
    lines = [
        f"contracts: {manifest.name} {digest_of(manifest)} (meta)",
        f"contracts: files held to their manifest SHA-256: {plan.integrity_checked}",  # type: ignore[attr-defined]
        f"contracts: {meta_fixtures} universal fixtures + {pack_fixtures} pack fixtures + {vector_count} signing vectors = {len(plan.items)} items",
        "contracts: " + ", ".join(f"{counts.get(name, 0)} {name}" for name in (ACCEPT, REJECT, HELD_ELSEWHERE, OUT_OF_SCOPE, "unclassified")),
        f"contracts: Python and TypeScript agree on all {ran} items run",
    ]
    return lines, plan.failures


def main() -> int:
    meta = mounted()
    spec = importlib.util.spec_from_file_location("conformance_api", ROOT / "conformance" / "api.py")
    assert spec is not None and spec.loader is not None
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    document = api.mounted()
    if meta is None and document is None:
        usage("neither MILLIFRAME_META_DIR nor MILLIFRAME_API_DIR is set: nothing is mounted to hold the SDKs to")
    failures: list[str] = []
    for name, part, where in (("contracts", contracts, meta), ("api", api.run, document)):
        if where is None:
            variable = "MILLIFRAME_META_DIR" if name == "contracts" else "MILLIFRAME_API_DIR"
            print(f"{name}: not run: {variable} is not set")
            continue
        lines, found = part(where)
        print("\n".join(lines))
        failures += found
    if failures:
        print(f"FAIL: conformance: {len(failures)} problem(s):", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("conformance ok: every part mounted held, and Python and TypeScript agree on every item")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
