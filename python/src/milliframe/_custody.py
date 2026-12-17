"""An answer from a self-hosted server or a local runtime, held to the custody record it carries before the client
returns it (:func:`held_to_custody`), with the request it was sent (:func:`request_problems`)."""

from __future__ import annotations

import hmac
import itertools
from pathlib import Path
from typing import Any, Iterable, Mapping, NamedTuple, Sequence

from . import semantics
from .errors import MilliframeError, VerificationError
from .semantics import Problem, codes_of
from .types import Analysis, InferenceEvent, Payload
from .verification import RESULT_OUTPUT_KEY, _verify_custody, compute_params_sha256, sha256_bytes, sha256_file


class HandedBack(NamedTuple):
    """A payload as a runtime handed it back, before it is held to the event: the name the runtime gave it (``None``
    where it names none: the CLI writes a file), its file name and media type where stated, its bytes."""

    name: str | None
    filename: str | None
    content_type: str | None
    data: bytes


class SentRequest(NamedTuple):
    """What a call asked a self-hosted server to run, as the server read it: the packs it named (none where it named
    none, and the server ran every pack it mounts), the options as sent (parsed back from the header) and the mode."""

    models: tuple[str, ...]
    model_options: Any
    mode: str


#: A server runs the packs a call names in that order, and where it names none every pack it mounts, in the order it
#: mounted them. No event states that order, so a request that named no pack is held in each order of the packs the
#: event states, up to this many packs (720 orders).
MAX_UNNAMED_PACKS = 6


def request_problems(event_raw: Mapping[str, Any], request: SentRequest, output: str) -> list[str]:
    """Why the event's custody record does not bind the request that was sent (``params_sha256``), or nothing.

    A server that ran with other options than the ones sent (a proxy that dropped the header, say) hands back a
    document made from another request, which every other digest would still vouch for. doc-redact's terms are bound
    by their number, so this holds a request that names terms without any record of them.
    """
    custody = event_raw.get("custody")
    stated = custody.get("params_sha256") if isinstance(custody, Mapping) else None
    if not isinstance(stated, str):
        return []  # verify_custody_digest has said so already
    ran = event_raw.get("models")
    packs = list(request.models) if request.models else [str(name) for name in ran] if isinstance(ran, Mapping) else []
    # A server refuses options for a pack it does not run, and options that are no object. An answer from a run that
    # left out a pack the options name is the answer to a request without them: the header did not reach the server.
    sent = request.model_options
    if sent is not None and not isinstance(sent, Mapping):
        return ["model_options was sent as no object, and no server runs such a request: the answer is to another one"]
    unrun = sorted(str(name) for name in (sent or {}) if name not in packs)
    if unrun:
        return [
            f"model_options names {', '.join(unrun)}, which did not run: the options did not reach the server (a proxy "
            "may have dropped the x-mf-model-options header), so the answer is to another request"
        ]
    shapeless = sorted(str(name) for name, options in (sent or {}).items() if not isinstance(options, Mapping))
    if shapeless:
        return [f"model_options.{shapeless[0]} was sent as no object, and no server runs such a request"]
    if request.models:
        orders: Iterable[Sequence[str]] = (request.models,)
    else:
        if len(packs) > MAX_UNNAMED_PACKS:
            return [
                f"{len(packs)} packs ran that the call did not name, in an order the event does not state: name them "
                "(models=[...]) to have the request held to params_sha256"
            ]
        orders = itertools.permutations(packs)
    try:
        for order in orders:
            if compute_params_sha256(order, model_options=request.model_options, output=output, mode=request.mode) == stated:
                return []
    except (TypeError, ValueError, OverflowError) as err:
        return [f"the request that was sent has no canonical form: {err}"]
    return [
        f"params_sha256 is not the hash of the request that was sent (its packs, model_options, output {output}, "
        f"mode {request.mode}): the server ran another request"
    ]


def verification_error(message: str, problems: Sequence[Problem]) -> VerificationError:
    return VerificationError(message, problems=tuple(problem.message for problem in problems), codes=codes_of(problems))


def held_to_custody(
    event_raw: Any,
    handed: HandedBack | None,
    input_bytes: bytes | None,
    *,
    source: str,
    request: SentRequest | None = None,
    output: str = "both",
    payload_asked: bool = True,
    input_file: Path | None = None,
    input_sha256: str | None = None,
) -> Analysis:
    """The event and the payload ``source`` handed back, held to the event's own custody record and to what it says.

    The input sent is given as its bytes, as the file that was sent (hashed here as it streams), or as the digest taken
    of it as it was sent (``input_sha256``): a file is never read whole to be held.

    The event must not contradict itself (:mod:`milliframe.semantics`: ``ok`` and its verdict, a refusal that hands
    nothing on, no input bound as its own output). Its record must bind the event's result and the input that was sent,
    and its digest must be the one of what it binds. A payload must be the one the record binds, by name and by SHA-256;
    a record that binds a payload nobody handed back (when one was asked for), or two, is refused. Where ``request`` is
    given, the record must bind it as well (``params_sha256``, with ``output``). An answer to a call that asked for no
    payload (``payload_asked=False``) may carry no record at all; it is then held to what it says alone. Raises
    :class:`VerificationError` with every reason and its code; nothing that fails is returned.
    """
    if not isinstance(event_raw, Mapping):
        raise MilliframeError(f"{source} did not answer with an event.")
    try:
        event = InferenceEvent.from_dict(event_raw)
    except (KeyError, TypeError, ValueError) as err:
        raise MilliframeError(f"{source} answered with an event this SDK cannot read.") from err
    custody = event_raw.get("custody")
    if custody is None and not payload_asked:
        # An event that carries no receipt (an event may carry none): nothing to recompute, and what it says is
        # held all the same.
        said = list(semantics.semantic_problems(event_raw))
        if said:
            raise verification_error(f"The answer of {source} contradicts itself.", said)
        return Analysis(event=event, payload=None)

    outputs = custody.get("outputs_sha256") if isinstance(custody, Mapping) else None
    problems: list[Problem] = []
    headline: str | None = None
    bound = (
        {str(name): digest for name, digest in outputs.items() if name != RESULT_OUTPUT_KEY}
        if isinstance(outputs, Mapping)
        else {}
    )
    if not isinstance(outputs, Mapping) or RESULT_OUTPUT_KEY not in outputs:
        problems.append(Problem(semantics.RESULT_UNBOUND, "custody.outputs_sha256.result is missing"))
        headline = f"{source} answered with an event whose custody record binds no result: nothing vouches for it."
    name: str | None = None
    if len(bound) > 1:
        problems.extend(
            Problem(semantics.PAYLOADS_AMBIGUOUS, f"outputs_sha256.{each} is one of several payloads bound") for each in sorted(bound)
        )
        headline = headline or f"The event binds {len(bound)} payloads ({', '.join(sorted(bound))}): a run hands on one."
    elif handed is None:
        if bound and payload_asked:
            (missing,) = bound
            problems.append(Problem(semantics.PAYLOAD_MISSING, f"outputs_sha256.{missing} is bound and was not handed back"))
            headline = headline or (
                f"The event binds a payload ({missing}) that {source} did not hand back. A server from before payload "
                "delivery answers with the event alone: run a newer engine image to have it handed back."
            )
    else:
        name = handed.name if handed.name is not None else next(iter(bound), None)
        if name is None or name not in bound:
            problems.append(Problem(semantics.OUTPUT_UNBOUND, f"outputs_sha256.{name or '<none>'} is not bound"))
            headline = headline or f"{source} handed back a payload ({name or 'unnamed'}) that the event binds nothing under."
            name = None
    # The input as it was sent, by its digest: taken once, and the same that is held to the record below.
    if input_bytes is not None:
        sent = sha256_bytes(input_bytes)
    elif input_sha256 is not None:
        sent = input_sha256
    elif input_file is not None:
        sent = sha256_file(input_file)
    else:
        sent = None
    if (
        handed is not None
        and sent is not None
        and event_raw.get("fused_verdict") != "ok"
        and hmac.compare_digest(sha256_bytes(handed.data), sent)
    ):
        # A transformed answer never hands its input back as the output; a clean pass-through (an ok verdict) may.
        problems.append(
            Problem(semantics.INPUT_AS_OUTPUT, f"The payload {source} handed back is the input itself, byte for byte.")
        )
    try:
        check, found = _verify_custody(
            dict(event_raw),
            input_sha256=sent,
            outputs={name: handed.data} if handed is not None and name is not None else None,
        )
    except ValueError as err:
        raise VerificationError(
            f"The answer of {source} cannot be held to its custody record: {err}",
            problems=(str(err),),
            codes=(semantics.RECEIPT_MALFORMED,),
        ) from err
    problems.extend(found)
    held = {"input": semantics.INPUT_MISMATCH, "result": semantics.RESULT_UNBOUND}
    if name is not None:
        held[f"output:{name}"] = semantics.OUTPUT_UNBOUND
    if any(problem.code == semantics.RESULT_UNBOUND for problem in problems):
        del held["result"]  # said already
    problems.extend(Problem(code, f"{key} was not checked") for key, code in held.items() if key not in check.checked_files)
    if request is not None:
        problems.extend(Problem(semantics.REQUEST_MISMATCH, said) for said in request_problems(event_raw, request, output))
    if problems:
        raise verification_error(headline or f"The answer of {source} does not hold to its own custody record.", problems)
    if handed is None or name is None:
        return Analysis(event=event, payload=None)
    return Analysis(
        event=event,
        payload=Payload(
            name=name,
            filename=handed.filename,
            content_type=handed.content_type or "application/octet-stream",
            sha256=str(bound[name]),
            data=handed.data,
        ),
    )
