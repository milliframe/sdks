"""Fail-closed checks of what an answer says, before anything it hands on is used.

A runtime's answer can be internally consistent byte for byte (every digest matches) and still say two contradictory
things: ``ok: true`` beside a ``block`` verdict, a refusal that names a file to release, or a "transformed" output
whose digest is the input's own. A caller that reads ``ok`` alone, or releases whatever file comes back, would then
pass what was refused or hand on the unredacted source. These checks read the decision, the action and the custody
record of an event or a job independently of one another and refuse any contradiction. They never judge a pack's own
answer (each pack's verdict is the runtime's alone): only the members every pack states alike.

``ok: false`` is no failure by itself. A successful transformation (``flag_segment``) and a valid refusal
(``block``) both carry it; what tells them apart is the verdict and what the record binds.

Every problem has a stable ``code`` (the constants below), so a caller can branch on why an answer was refused
without reading its message.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Mapping

#: ``ok`` is not the boolean its verdict fixes: true exactly when ``fused_verdict`` is ``ok``.
OK_CONTRADICTS_VERDICT = "ok_contradicts_verdict"
#: A refusal (a ``block`` verdict, a ``failed`` job) that binds or names an output, or a payload handed back with one.
REFUSAL_BINDS_OUTPUT = "refusal_binds_output"
#: A refusal whose recommended action releases or forwards content.
REFUSAL_RELEASE_ACTION = "refusal_release_action"
#: An output of a transformed answer (any verdict but ``ok``) or of a job bound under the input's own digest: the
#: source stands in for the output it should be.
INPUT_AS_OUTPUT = "input_as_output"
#: An event's custody record binds no result (``outputs_sha256.result``): it vouches for nothing the event says.
RESULT_UNBOUND = "result_unbound"
#: ``model_versions`` does not name exactly the packs under ``models``.
VERSIONS_MISMATCH = "versions_mismatch"
#: A job states options for a pack it does not run.
OPTIONS_FOR_ABSENT_PACK = "options_for_absent_pack"
#: A receipt signed on the wrong side of the boundary: a Cloud job not signed by the Cloud, or an offline run that
#: claims the Cloud's signature.
SIGNER_BOUNDARY = "signer_boundary"
#: A signing key named in another family than its signer's (a customer key under a reserved name, a Cloud key outside
#: ``rcpt-key-``).
KEY_FAMILY = "key_family"
#: A receipt member is missing or not of its form.
RECEIPT_MALFORMED = "receipt_malformed"
#: A receipt's members contradict each other (``outputs_sha256.output_media`` and ``output_sha256``, the packs of
#: ``bundle_sha256s`` and ``pipeline_sha256s``).
RECEIPT_BINDING = "receipt_binding"
#: ``digest_sha256`` is not the digest of the members it binds.
DIGEST_MISMATCH = "digest_mismatch"
#: ``outputs_sha256.result`` is not the digest of the event's own result.
RESULT_MISMATCH = "result_mismatch"
#: ``params_sha256`` is not the digest of the request that was sent or that the job states.
REQUEST_MISMATCH = "request_mismatch"
#: The input that was sent is not the one ``input_sha256`` binds.
INPUT_MISMATCH = "input_mismatch"
#: Bytes handed back or downloaded are not the ones their name binds.
OUTPUT_MISMATCH = "output_mismatch"
#: A pack file is not the one ``bundle_sha256s`` binds.
PACK_MISMATCH = "pack_mismatch"
#: An output asked for has no digest in the receipt, so nothing could vouch for its bytes.
OUTPUT_UNBOUND = "output_unbound"
#: A payload the record binds was not handed back.
PAYLOAD_MISSING = "payload_missing"
#: More than one payload is bound or handed back, and a run hands on one.
PAYLOADS_AMBIGUOUS = "payloads_ambiguous"
#: There is no custody record to hold an answer or a download to.
RECEIPT_MISSING = "receipt_missing"

#: Delivery modes that run without the hosted API: their receipts are unsigned or signed by the customer's own key.
OFFLINE_DELIVERY_MODES = frozenset({"self_hosted_container", "local_nano", "browser_webgpu", "browser_wasm"})
#: The signer kind prefixes of the two signing sides (the suffix names the algorithm, which the receipt states).
CLOUD_SIGNER_PREFIX = "milliframe_cloud_"
CUSTOMER_SIGNER_PREFIX = "customer_"
#: Outputs of a record that are no transformed content: the event's own result, and a job's events.
_EVENT_RECORD_OUTPUTS = frozenset({"result"})
_JOB_RECORD_OUTPUTS = frozenset({"result", "events_jsonl"})
#: Recommended actions that hand content on. A refusal never recommends one.
_RELEASE_ACTION_PREFIXES = ("release", "forward")


@dataclass(frozen=True)
class Problem:
    """One reason an answer does not hold: a stable ``code`` and a sentence for people."""

    code: str
    message: str


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def is_release_action(action: Any) -> bool:
    """Whether a recommended action hands content on (``release_redacted_document``, ``forward_sanitized_payload``)."""
    if not isinstance(action, str):
        return False
    return any(action == prefix or action.startswith(prefix + "_") for prefix in _RELEASE_ACTION_PREFIXES)


def _echoed_outputs(custody: Mapping[str, Any], records: frozenset[str]) -> list[Problem]:
    """Outputs bound under the input's own digest."""
    found: list[Problem] = []
    source = custody.get("input_sha256")
    if not isinstance(source, str):
        return found
    outputs = _mapping(custody.get("outputs_sha256")) or {}
    for name in sorted(str(key) for key in outputs):
        if name not in records and outputs[name] == source:
            found.append(
                Problem(
                    INPUT_AS_OUTPUT,
                    f"outputs_sha256.{name} is the input's own digest: the source stands in for the output it should be.",
                )
            )
    if custody.get("output_sha256") == source:
        found.append(Problem(INPUT_AS_OUTPUT, "output_sha256 is the input's own digest: the source stands in for the output."))
    return found


def _bound_outputs(custody: Mapping[str, Any] | None, records: frozenset[str]) -> list[str]:
    """The outputs a record binds beyond its own records, by name (``output_sha256`` as ``output_sha256``)."""
    if custody is None:
        return []
    outputs = _mapping(custody.get("outputs_sha256")) or {}
    named = sorted(str(name) for name in outputs if name not in records)
    if custody.get("output_sha256") is not None and "output_media" not in named:
        named.append("output_sha256")
    return named


def _named_files(artifacts: Mapping[str, Any] | None, members: tuple[str, ...]) -> list[str]:
    """The artifact members that name a file to fetch."""
    if artifacts is None:
        return []
    named: list[str] = []
    for member in members:
        value = artifacts.get(member)
        if isinstance(value, str) and value:
            named.append(member)
        elif isinstance(value, Mapping) and any(isinstance(url, str) and url for url in value.values()):
            named.append(member)
    return named


def event_problems(event: Mapping[str, Any]) -> list[Problem]:
    """What an inference event says that contradicts itself (the rules across an inference event's members).

    * ``ok`` is ``true`` exactly when ``fused_verdict`` is ``ok``: ``ok: true`` beside ``flag_segment``, ``block`` or
      any other verdict is refused, and so is ``ok: false`` beside ``ok``;
    * a ``block`` verdict is a refusal: it binds no output beyond its own result, names no file to fetch and
      recommends no action that releases or forwards content;
    * a transformed event (any verdict but ``ok``: ``flag_segment``, ``review``, ``block``, or none) binds no output
      under the input's own digest. An ``ok`` verdict transformed nothing, so a clean pass-through may hand its input
      on as it came, and its bytes are still held to the digest it binds;
    * a custody record binds the event's result (``outputs_sha256.result``), and ``model_versions`` names exactly the
      packs under ``models``;
    * an offline delivery mode never carries the Cloud's signature.
    """
    problems: list[Problem] = []
    ok = event.get("ok")
    verdict = event.get("fused_verdict")
    if not isinstance(ok, bool):
        problems.append(Problem(OK_CONTRADICTS_VERDICT, f"ok is {ok!r}, not a boolean: nothing can be read from it."))
    elif isinstance(verdict, str) and ok != (verdict == "ok"):
        if ok:
            problems.append(
                Problem(
                    OK_CONTRADICTS_VERDICT,
                    f"ok is true beside a {verdict!r} verdict: only an 'ok' verdict passes, so the event contradicts itself.",
                )
            )
        else:
            problems.append(Problem(OK_CONTRADICTS_VERDICT, "ok is false beside an 'ok' verdict: the event contradicts itself."))

    custody = _mapping(event.get("custody"))
    if verdict == "block":
        bound = _bound_outputs(custody, _EVENT_RECORD_OUTPUTS)
        if bound:
            problems.append(
                Problem(
                    REFUSAL_BINDS_OUTPUT,
                    f"A block verdict is a refusal and hands nothing on, and its record binds {', '.join(bound)}.",
                )
            )
        files = _named_files(_mapping(event.get("artifacts")), ("output_media_url", "output_media_urls"))
        if files:
            problems.append(
                Problem(
                    REFUSAL_BINDS_OUTPUT,
                    f"A block verdict is a refusal and hands nothing on, and the event names a file at artifacts.{files[0]}.",
                )
            )
        action = event.get("recommended_action")
        if is_release_action(action):
            problems.append(
                Problem(
                    REFUSAL_RELEASE_ACTION,
                    f"A block verdict is a refusal, and the event recommends {action!r}, an action that hands content on.",
                )
            )

    models = _mapping(event.get("models"))
    versions = _mapping(event.get("model_versions"))
    if models is not None and versions is not None and set(map(str, models)) != set(map(str, versions)):
        problems.append(
            Problem(
                VERSIONS_MISMATCH,
                f"model_versions names {sorted(map(str, versions))}, and the event answers for {sorted(map(str, models))}.",
            )
        )

    if custody is not None:
        outputs = _mapping(custody.get("outputs_sha256"))
        if outputs is None or "result" not in outputs:
            problems.append(
                Problem(
                    RESULT_UNBOUND,
                    "The event's custody record binds no result (outputs_sha256.result): it vouches for nothing the event says.",
                )
            )
        if verdict != "ok":
            # Never substitute the input for a transformed output. A clean pass-through (an ok verdict) is no
            # transformation: what it hands on may be what it was given.
            problems.extend(_echoed_outputs(custody, _EVENT_RECORD_OUTPUTS))
        signer = custody.get("signer_kind")
        if event.get("delivery_mode") in OFFLINE_DELIVERY_MODES and isinstance(signer, str) and signer.startswith(CLOUD_SIGNER_PREFIX):
            problems.append(
                Problem(
                    SIGNER_BOUNDARY,
                    f"A {event.get('delivery_mode')} event carries the Cloud's signature ({signer}): no offline runtime holds that key.",
                )
            )
    return problems


def job_problems(job: Mapping[str, Any]) -> list[Problem]:
    """What a batch job states that contradicts itself (the rules across a batch job's members).

    * a ``failed`` job is a refusal: it names no file to fetch and its record binds no output beyond its events;
    * no output is bound under the input's own digest: a job states no verdict of its own, so alone it is held
      strictly (``verify_custody_digest(job, event=...)`` lets the event its receipt binds decide, as for an event);
    * options are stated only for packs the job runs;
    * a ``cloud_batch`` receipt is signed by the Cloud, and a ``self_hosted_container`` one never is.
    """
    problems: list[Problem] = []
    custody = _mapping(job.get("custody"))
    if job.get("status") == "failed":
        files = _named_files(
            _mapping(job.get("artifacts")),
            ("output_media_url", "output_media_urls", "structured_urls", "events_jsonl_url"),
        )
        if files:
            problems.append(
                Problem(REFUSAL_BINDS_OUTPUT, f"A failed job hands nothing on, and it names a file at artifacts.{files[0]}.")
            )
        bound = _bound_outputs(custody, _JOB_RECORD_OUTPUTS)
        if bound:
            problems.append(
                Problem(REFUSAL_BINDS_OUTPUT, f"A failed job hands nothing on, and its record binds {', '.join(bound)}.")
            )

    models = job.get("models")
    options = _mapping(job.get("model_options"))
    if isinstance(models, (list, tuple)) and options is not None:
        absent = sorted(str(name) for name in options if name not in models)
        if absent:
            problems.append(
                Problem(
                    OPTIONS_FOR_ABSENT_PACK,
                    f"model_options names {', '.join(absent)}, which the job does not run (models {list(models)}).",
                )
            )

    if custody is not None:
        problems.extend(_echoed_outputs(custody, _JOB_RECORD_OUTPUTS))
        signer = custody.get("signer_kind")
        delivery = job.get("delivery_mode")
        if isinstance(signer, str):
            if delivery == "cloud_batch" and not signer.startswith(CLOUD_SIGNER_PREFIX):
                problems.append(
                    Problem(
                        SIGNER_BOUNDARY,
                        f"A cloud_batch job's receipt is signed by the Cloud's receipt key, and this one is {signer!r}.",
                    )
                )
            elif delivery == "self_hosted_container" and signer.startswith(CLOUD_SIGNER_PREFIX):
                problems.append(
                    Problem(
                        SIGNER_BOUNDARY,
                        f"A self_hosted_container job carries the Cloud's signature ({signer}): no offline runtime holds that key.",
                    )
                )
    return problems


def is_event(document: Mapping[str, Any]) -> bool:
    """An inference event, told apart by its verdict and its reason codes."""
    return "fused_verdict" in document and "reason_codes" in document


def is_job(document: Mapping[str, Any]) -> bool:
    """A batch job, told apart as the runtime tells it: a ``job_id`` and a ``status``, no ``session_id``."""
    return "job_id" in document and "status" in document and "session_id" not in document and "digest_sha256" not in document


def semantic_problems(document: Any) -> tuple[Problem, ...]:
    """The contradictions in an inference event or a batch job (as a mapping, or as :class:`~milliframe.InferenceEvent`
    or :class:`~milliframe.BatchJob`); none for anything else. See :func:`event_problems` and :func:`job_problems`."""
    raw = getattr(document, "raw", None)
    if isinstance(raw, Mapping) and raw:
        document = raw
    elif is_dataclass(document) and not isinstance(document, type):
        # Built in code rather than read from an answer: its members, as an answer would state them.
        document = asdict(document)
    if not isinstance(document, Mapping):
        return ()
    if is_event(document):
        return tuple(event_problems(document))
    if is_job(document):
        return tuple(job_problems(document))
    return ()


def codes_of(problems: Any) -> tuple[str, ...]:
    """The distinct codes of some problems, in the order they first appear."""
    return tuple(dict.fromkeys(problem.code for problem in problems))
