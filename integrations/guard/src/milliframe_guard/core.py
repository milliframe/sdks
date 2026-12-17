"""Run a check on the Cloud API, on your own server or through the Milliframe CLI, and get one answer back, its custody
record recomputed.

Each check is the SDK's own (``Client.audit_pdf``, ``audit_office``, ``sanitize_payload``, ``redact_pdf``): on your own
server, and through the CLI, the answer is the event that comes back, with the file a pack hands on in place of its
input (doc-redact's redacted PDF, agent-payload-cdr's sanitized message) where it hands one on. On the Cloud API a check
is a job: the file is uploaded once, the job is submitted with an idempotency key, waited for, and its ``events.jsonl``
and the file it hands on are downloaded and held to the job's receipt. Wherever it ran, the custody digest, the digests
of the bytes sent, of the answer's result and of the file handed on are recomputed, and the record is held to the
request that was sent (its pack, its options, the output asked for), before anything is returned. The guard reads the
pack's own words into its results and raises :class:`UnverifiedAnswerError` where the SDK found a record that does not
hold.
"""

from __future__ import annotations

import hmac
import math
import mimetypes
import os
import re
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence, Union

import milliframe
from milliframe import (
    BASE_URL,
    Analysis,
    BatchJob,
    Client,
    CustodyReceipt,
    InferenceEvent,
    MilliframeError,
    SubprocessMfBackend,
    VerificationError,
    sha256_bytes,
)

from .config import client_from_env
from .errors import GuardError, InputRefusedError, JobFailedError, NotWrittenError, UnverifiedAnswerError
from .files import write_new
from .results import Check, Custody, Finding, Redaction, Removal, Sanitized

FileInput = Union[str, "os.PathLike[str]", bytes, bytearray, memoryview]

DOC_FORENSICS = "doc-forensics"
OFFICE_FORENSICS = "office-forensics"
AGENT_PAYLOAD_CDR = "agent-payload-cdr"
DOC_REDACT = "doc-redact"
#: The four packs this guard runs, by what each one is for.
MODELS = (DOC_FORENSICS, OFFICE_FORENSICS, AGENT_PAYLOAD_CDR, DOC_REDACT)

#: What a pack hands on beside its answer, by the name its custody record gives it.
PAYLOAD_OUTPUTS = {AGENT_PAYLOAD_CDR: "sanitized_payload", DOC_REDACT: "redacted_pdf"}

#: The rules doc-redact 2026.12 has. A server with a newer rulebook may have more: the server decides.
REDACTION_RULES = ("us_ssn", "us_ein", "iban_mod97", "luhn_pan", "aba_routing", "email", "phone", "dob", "mrn", "case_number")

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
#: Texts sent together by :meth:`Guard.sanitize_texts` are joined by this, which holds nothing the pack takes out.
BATCH_SEPARATOR = b"\n\n"
DEFAULT_BATCH_BYTES = 512 * 1024

_PDF_MAGIC = b"%PDF-"
_ZIP_MAGIC = b"PK\x03\x04"
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
#: An RFC 5322 header line: a field name of printable characters but the colon, then the colon.
_HEADER_LINE = re.compile(rb"^[!-9;-~]+:")
_OFFICE_TYPES = {
    "ooxml": "application/zip",
    "ole2": "application/x-ole-storage",
    "eml": "message/rfc822",
}


def file_kind(data: bytes) -> str | None:
    """What a file is by its first bytes: ``pdf``, ``ooxml`` (a .docx/.xlsx/.pptx package), ``ole2`` (a legacy
    .doc/.xls/.ppt), ``eml`` (an email message) or ``None``."""
    if _PDF_MAGIC in data[:1024]:
        return "pdf"
    if data.startswith(_ZIP_MAGIC):
        return "ooxml"
    if data.startswith(_OLE2_MAGIC):
        return "ole2"
    lines = data[:65536].replace(b"\r\n", b"\n").split(b"\n")
    if lines and lines[0].startswith(b"From "):
        lines = lines[1:]
    headers = 0
    for line in lines:
        if not line.strip():
            break
        if _HEADER_LINE.match(line):
            headers += 1
        elif not line[:1].isspace():  # a folded header line goes on with white space
            return None
    return "eml" if headers >= 2 else None


def _replaceable_pdf(path: Path) -> bool:
    """Whether a redacted file may take the place of the file at ``path``: a regular file named ``.pdf`` whose first
    bytes are ``%PDF-``. Stricter than :func:`file_kind`, which finds a header anywhere in the first 1024 bytes, so that
    a script or a config file that only quotes one is never replaced."""
    try:
        if path.suffix.lower() != ".pdf" or not path.is_file():
            return False
        with path.open("rb") as handle:
            return handle.read(len(_PDF_MAGIC)) == _PDF_MAGIC
    except OSError:
        return False


@dataclass(frozen=True)
class _Answer:
    event: InferenceEvent
    receipt: CustodyReceipt
    job: BatchJob | None
    checked: tuple[str, ...]
    #: The payload the server handed back beside its answer, already held to its custody digest.
    delivered: bytes | None


def _findings(event: InferenceEvent, model: str) -> tuple[Finding, ...]:
    return tuple(Finding.from_reason(reason) for reason in event.reason_codes if reason.model_id in (None, model))


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def rebuild_payload(data: bytes, details: Mapping[str, Any]) -> bytes:
    """The payload agent-payload-cdr hands on: the input with the answer's ``actions`` taken out.

    The pack writes no byte of its own (its contract: what is handed on is the input with stretches removed), so the
    payload is exactly the input without those stretches. Raises :class:`UnverifiedAnswerError` where the list is cut
    short or its stretches overlap, run backwards or reach past the input.
    """
    actions = details.get("actions")
    if not isinstance(actions, list):
        raise UnverifiedAnswerError("The answer lists no removals, so the sanitized payload cannot be rebuilt from it.")
    total = _int(details.get("actions_total"))
    if total is not None and total != len(actions):
        raise UnverifiedAnswerError(
            f"The answer lists {len(actions)} of {total} removals, so the sanitized payload cannot be rebuilt from it."
        )
    out = bytearray()
    position = 0
    for action in actions:
        offset = _int(action.get("byte_offset")) if isinstance(action, Mapping) else None
        length = _int(action.get("bytes")) if isinstance(action, Mapping) else None
        if offset is None or length is None or length < 1 or offset < position or offset + length > len(data):
            raise UnverifiedAnswerError("The answer's removals do not fit the input, so nothing from it is handed on.")
        out += data[position:offset]
        position = offset + length
    out += data[position:]
    return bytes(out)


class Guard:
    """Milliframe's document and payload checks, the same on the Cloud API, on your own server and through the CLI.

    ``client`` is a ``milliframe.Client``: ``Client(api_key=...)`` for the Cloud API,
    ``Client.from_local_server(unix_socket=...)`` for your own ``--network=none`` server, or
    ``Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[...], license_path=...))`` for the
    Milliframe CLI on this machine. :meth:`from_env` builds it from ``MILLIFRAME_UNIX_SOCKET``,
    ``MILLIFRAME_SERVER_URL``, ``MILLIFRAME_CLI`` or ``MILLIFRAME_API_KEY``.

    On the Cloud API one guard runs at most ``max_concurrency`` jobs at once (default 4), from as many threads; more
    wait for one to end. Where the account runs fewer at once (the free Sandbox runs one), the API answers ``429
    concurrency_limit`` and a check waits for room, within ``wait_timeout``. ``max_concurrency=1`` runs them one at a
    time. A self-hosted server and the CLI take calls as they come.
    """

    def __init__(
        self,
        client: Client,
        *,
        wait_timeout: float = 300.0,
        poll_interval: float = 1.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_concurrency: int = 4,
    ) -> None:
        if not isinstance(client, Client):
            raise TypeError("client must be a milliframe.Client.")
        if client.runtime not in ("cloud", "self_hosted") and not isinstance(client.local_backend, SubprocessMfBackend):
            raise GuardError(
                "The guard runs checks on the Cloud API, on your own server or through the Milliframe CLI "
                "(local_backend=SubprocessMfBackend(...)); this local client has no CLI to run a document pack through."
            )
        if wait_timeout <= 0 or poll_interval <= 0 or max_bytes < 1:
            raise ValueError("wait_timeout, poll_interval and max_bytes must be positive.")
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
            raise ValueError("max_concurrency is a whole number of Cloud jobs from 1.")
        self.client = client
        self.wait_timeout = float(wait_timeout)
        self.poll_interval = float(poll_interval)
        self.max_bytes = int(max_bytes)
        self.max_concurrency = max_concurrency
        #: As many Cloud jobs as may run at once: each check on the Cloud holds one slot while it runs.
        self._cloud_slots = threading.BoundedSemaphore(max_concurrency)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **options: Any) -> Guard:
        """A guard for the one destination the environment names (see :mod:`milliframe_guard.config`)."""
        return cls(client_from_env(environ), **options)

    # --- where files go --------------------------------------------------------------------------------------

    @property
    def where(self) -> str:
        """``cloud``, ``self_hosted`` or ``local_cli``."""
        if self.client.runtime == "cloud":
            return "cloud"
        return "local_cli" if self.client.runtime == "local_nano" else "self_hosted"

    def destination(self) -> str:
        """One sentence that says where files go."""
        if self.client.runtime == "cloud":
            if self.client.base_url.rstrip("/") == BASE_URL:
                return "Files are uploaded to the Milliframe Cloud API."
            return f"Files are uploaded to the Milliframe API at {self.client.base_url}."
        backend = self.client.local_backend
        if isinstance(backend, SubprocessMfBackend):
            return f"Files go to the Milliframe CLI on this machine ({backend.mf_bin}). Nothing leaves this machine."
        if self.client.unix_socket:
            return f"Files go to your own Milliframe server on the Unix socket {self.client.unix_socket}. Nothing leaves this machine."
        return f"Files go to your own Milliframe server at {self.client.base_url}."

    def mounted_models(self) -> frozenset[str] | None:
        """The packs your own server says it runs, or ``None`` on the Cloud API, through the CLI (its packs are files
        it reads when it runs) or when the server cannot be asked."""
        if self.client.runtime != "self_hosted":
            return None
        try:
            models = self.client.status().models
        except MilliframeError:
            return None
        return frozenset(models) if models is not None else None

    # --- the four checks -------------------------------------------------------------------------------------

    def audit_pdf(self, file: FileInput, *, filename: str | None = None, evidence_text: bool = False) -> Check:
        """Check a PDF with doc-forensics: text a reader cannot see, instructions written for an AI, black boxes over
        text that is still there, edits made after the file was first saved.

        A finding names the file's own text (what hidden text says, what an edit changed, a form field's name) by its
        SHA-256 alone. ``evidence_text=True`` asks for the text beside its digest: it is then in the answer, and on the
        Cloud API in the job's records. A check's ``to_dict()`` still leaves it out unless ``include_text`` is given.
        """
        if not isinstance(evidence_text, bool):
            raise TypeError("evidence_text must be True or False.")
        data, name = self._read(file, filename, default_name="document.pdf")
        if file_kind(data) != "pdf":
            raise InputRefusedError(f"{name} is not a PDF (no %PDF- header in its first 1024 bytes).")
        options = {"evidence_text": True} if evidence_text else None
        answer = self._run(DOC_FORENSICS, data, filename=name, content_type="application/pdf", options=options, output="json")
        return self._check(DOC_FORENSICS, answer)

    def audit_office(self, file: FileInput, *, filename: str | None = None) -> Check:
        """Check a Word, Excel or PowerPoint file (.docx/.xlsx/.pptx, legacy .doc/.xls/.ppt) or an .eml message with
        office-forensics: hidden text, very hidden sheets, macros, tracked changes that still hold deleted text."""
        data, name = self._read(file, filename, default_name="document.bin")
        kind = file_kind(data)
        if kind not in _OFFICE_TYPES:
            raise InputRefusedError(
                f"{name} is not an Office file or an email. office-forensics reads .docx, .xlsx and .pptx packages, "
                "legacy .doc, .xls and .ppt files, and .eml messages."
            )
        content_type = _OFFICE_TYPES[kind] if kind == "eml" else (mimetypes.guess_type(name)[0] or _OFFICE_TYPES[kind])
        answer = self._run(OFFICE_FORENSICS, data, filename=name, content_type=content_type, options=None, output="json")
        return self._check(OFFICE_FORENSICS, answer)

    def sanitize_payload(
        self,
        payload: str | bytes,
        *,
        as_text: bool = False,
        image_hosts: Sequence[str] | None = None,
        plain: bool | None = None,
        tool_pin: Mapping[str, Any] | None = None,
    ) -> Sanitized:
        """Take out of an agent's payload what a model reads and a person does not see, with agent-payload-cdr.

        ``payload`` is an MCP JSON-RPC message, any JSON, or text (a tool result, a fetched page). ``as_text`` reads
        it as text whatever it begins with. ``image_hosts`` are hosts whose images may stay (``*.example.org`` for a
        whole domain); ``plain`` says the text is not Markdown or HTML; ``tool_pin`` holds a ``tools/list`` result
        to a pin made earlier.
        """
        if isinstance(payload, str):
            data = payload.encode("utf-8")
        elif isinstance(payload, (bytes, bytearray, memoryview)):
            data = bytes(payload)
        else:
            raise TypeError("payload must be text or bytes.")
        if not data:
            raise InputRefusedError("The payload is empty.")
        if len(data) > self.max_bytes:
            raise InputRefusedError(f"The payload is {len(data)} bytes, more than the {self.max_bytes} this guard sends.")
        options: dict[str, Any] = {"input": "text" if as_text else "payload"}
        if image_hosts is not None:
            if isinstance(image_hosts, (str, bytes)) or not all(isinstance(host, str) and host for host in image_hosts):
                raise TypeError("image_hosts must be a list of host names.")
            options["image_hosts"] = list(image_hosts)
        if plain is not None:
            options["plain"] = bool(plain)
        if tool_pin is not None:
            if not isinstance(tool_pin, Mapping):
                raise TypeError("tool_pin must be the pin object an earlier tools/list was pinned to.")
            options["tool_pin"] = dict(tool_pin)
        as_json = not as_text and data.lstrip()[:1] in (b"{", b"[")
        answer = self._run(
            AGENT_PAYLOAD_CDR,
            data,
            filename="payload.json" if as_json else "payload.txt",
            content_type="application/json" if as_json else "text/plain; charset=utf-8",
            options=options,
            output="both",
        )
        return self._sanitized(data, answer)

    def sanitize_texts(
        self,
        texts: Sequence[str],
        *,
        image_hosts: Sequence[str] | None = None,
        plain: bool | None = None,
        max_batch_bytes: int = DEFAULT_BATCH_BYTES,
    ) -> list[Sanitized]:
        """Sanitize many texts (pages, chunks, retrieved passages) in as few calls as fit, one answer each.

        Texts are joined by a blank line into payloads of at most ``max_batch_bytes`` and each payload is one call:
        on the Cloud API one scan, not one a text. Every removal of the answer lies inside one text, and each text's
        result is that text with its own removals taken out; the whole is checked against the payload's custody
        digest. Where a removal crosses from one text into another (an HTML comment opened in one and closed in the
        next), or a payload is quarantined, those texts are sent again one by one. Each result's ``custody`` is its
        payload's and ``batch_range`` says where the text stood in it.
        """
        if isinstance(texts, (str, bytes)) or not all(isinstance(text, str) for text in texts):
            raise TypeError("texts must be a list of strings.")
        if max_batch_bytes < 1:
            raise ValueError("max_batch_bytes must be positive.")
        encoded = [text.encode("utf-8") for text in texts]
        results: list[Sanitized | None] = [None] * len(encoded)
        batches: list[list[int]] = []
        size = 0
        for index, data in enumerate(encoded):
            extra = len(data) + (len(BATCH_SEPARATOR) if batches and batches[-1] else 0)
            if batches and batches[-1] and size + extra <= max_batch_bytes:
                batches[-1].append(index)
                size += extra
            else:
                batches.append([index])
                size = len(data)
        for batch in batches:
            joined = BATCH_SEPARATOR.join(encoded[index] for index in batch)
            if not joined:
                raise InputRefusedError("There is no text to sanitize.")
            split = self._sanitize_batch(batch, encoded, joined, image_hosts=image_hosts, plain=plain)
            for index in batch:
                results[index] = split[index] if split is not None else self.sanitize_payload(
                    texts[index], as_text=True, image_hosts=image_hosts, plain=plain
                )
        return [result for result in results if result is not None]

    def _sanitize_batch(
        self,
        batch: Sequence[int],
        encoded: Sequence[bytes],
        joined: bytes,
        *,
        image_hosts: Sequence[str] | None,
        plain: bool | None,
    ) -> dict[int, Sanitized] | None:
        """One payload's answer split back into its texts, or ``None`` when it cannot be split cleanly."""
        options: dict[str, Any] = {"input": "text"}
        if image_hosts is not None:
            options["image_hosts"] = list(image_hosts)
        if plain is not None:
            options["plain"] = bool(plain)
        answer = self._run(
            AGENT_PAYLOAD_CDR,
            joined,
            filename="payload.txt",
            content_type="text/plain; charset=utf-8",
            options=options,
            output="both",
        )
        whole = self._sanitized(joined, answer)
        if whole.payload is None and len(batch) > 1:
            return None  # quarantined: which text it was is found by sending them one by one
        ranges: list[tuple[int, int, int]] = []
        start = 0
        for index in batch:
            ranges.append((index, start, start + len(encoded[index])))
            start += len(encoded[index]) + len(BATCH_SEPARATOR)
        mine: dict[int, list[Removal]] = {index: [] for index in batch}
        for removal in whole.removed:
            owner = next(
                (index for index, low, high in ranges if low <= removal.byte_offset and removal.byte_offset + removal.length <= high),
                None,
            )
            if owner is None:
                return None  # a removal across two texts: the texts are answered one by one
            mine[owner].append(removal)
        severities = {finding.code: finding.severity for finding in whole.findings}
        out: dict[int, Sanitized] = {}
        parts: list[bytes] = []
        for index, low, high in ranges:
            own = [
                Removal(
                    code=removal.code,
                    kind=removal.kind,
                    json_pointer=removal.json_pointer,
                    byte_offset=removal.byte_offset - low,
                    length=removal.length,
                    items=removal.items,
                )
                for removal in mine[index]
            ]
            data = encoded[index]
            if whole.payload is None:
                payload: bytes | None = None
            else:
                pieces = bytearray()
                position = 0
                for removal in own:
                    pieces += data[position : removal.byte_offset]
                    position = removal.byte_offset + removal.length
                pieces += data[position:]
                payload = bytes(pieces)
                parts.append(payload)
            codes: dict[str, list[Removal]] = {}
            for removal in own:
                codes.setdefault(removal.code, []).append(removal)
            findings = tuple(
                Finding(
                    code=code,
                    severity=severities.get(code, "high"),
                    confidence=1.0,
                    model_id=AGENT_PAYLOAD_CDR,
                    evidence={"changes": len(group), "first_byte_offset": group[0].byte_offset, "kind": group[0].kind},
                )
                for code, group in codes.items()
            )
            verdict = "quarantine" if payload is None else ("sanitized" if own else "pass")
            out[index] = Sanitized(
                verdict=verdict,
                fused_verdict={"quarantine": "block", "sanitized": "flag_segment", "pass": "ok"}[verdict],
                payload=payload,
                removed=tuple(own),
                findings=findings if payload is not None else whole.findings,
                details={"verdict": verdict, "actions": [removal.to_dict() for removal in own], "batch_range": [low, high]},
                custody=whole.custody,
                where=whole.where,
                model_version=whole.model_version,
                event=whole.event,
                batch_range=(low, high),
            )
        if whole.payload is not None and BATCH_SEPARATOR.join(parts) != whole.payload:
            raise UnverifiedAnswerError("The texts rebuilt one by one do not add up to the payload the answer vouches for.")
        return out

    def redact_pdf(
        self,
        file: FileInput,
        *,
        filename: str | None = None,
        rules: Sequence[str] | str | None = None,
        terms: Sequence[str] | None = None,
        regions: Iterable[Mapping[str, Any]] | None = None,
        exemption: str | None = None,
        fill: str | None = None,
        allow_undecodable_text: bool | None = None,
    ) -> Redaction:
        """Cut text, images and shapes out of a PDF for good with doc-redact, and check the result.

        ``rules`` names rules (:data:`REDACTION_RULES`) or is ``"all"``; ``terms`` are words to cut wherever they
        stand (never written to any answer, log or record); ``regions`` are boxes ``{"page": 1, "bbox_pt": [x0, y0,
        x1, y1]}``. With none of the three, the pack runs every rule it has.
        """
        data, name = self._read(file, filename, default_name="document.pdf")
        if file_kind(data) != "pdf":
            raise InputRefusedError(f"{name} is not a PDF (no %PDF- header in its first 1024 bytes).")
        options: dict[str, Any] = {}
        if rules is not None:
            if rules == "all":
                options["rules"] = "all"
            elif isinstance(rules, (str, bytes)) or not all(isinstance(rule, str) and rule for rule in rules):
                raise TypeError('rules must be "all" or a list of rule names.')
            else:
                options["rules"] = list(rules)
        if terms:
            if isinstance(terms, (str, bytes)) or not all(isinstance(term, str) and term.strip() for term in terms):
                raise TypeError("terms must be a list of non-empty strings.")
            options["deny_terms"] = list(terms)
        if regions:
            options["regions"] = [self._region(region) for region in regions]
        if exemption is not None:
            options["exemption"] = exemption
        if fill is not None:
            if fill not in ("black", "white"):
                raise ValueError('fill is "black" or "white".')
            options["fill"] = fill
        if allow_undecodable_text is not None:
            options["allow_undecodable_text"] = bool(allow_undecodable_text)
        answer = self._run(DOC_REDACT, data, filename=name, content_type="application/pdf", options=options or None, output="both")
        return self._redaction(answer)

    def redact_pdf_to(
        self,
        file: FileInput,
        output_path: str | os.PathLike[str],
        *,
        overwrite: bool = False,
        filename: str | None = None,
        rules: Sequence[str] | str | None = None,
        terms: Sequence[str] | None = None,
        regions: Iterable[Mapping[str, Any]] | None = None,
        exemption: str | None = None,
        fill: str | None = None,
        allow_undecodable_text: bool | None = None,
    ) -> Redaction:
        """Redact ``file`` and write the redacted PDF to ``output_path``.

        A file already at ``output_path`` is kept unless ``overwrite``, and ``overwrite`` replaces only a PDF: a file
        named ``.pdf`` that starts with ``%PDF-``. Both are checked before anything is sent and again just before the
        write, which narrows the time another program has to swap the file but cannot close it. Raises
        :class:`NotWrittenError` when the pack refused the file or the server did not hand back the redacted PDF: its
        ``redaction`` holds the answer, and nothing was written.
        """
        target = Path(output_path).expanduser()
        if target.exists() and not overwrite:
            raise InputRefusedError(f"{target.name} already exists. Choose another output path or allow overwriting.")
        if target.exists() and not _replaceable_pdf(target):
            raise InputRefusedError(
                f"{target.name} already exists and is not a PDF (a file named .pdf that starts with %PDF-): a redacted "
                "file replaces only a PDF."
            )
        if not target.parent.is_dir():
            raise InputRefusedError(f"The folder for {target.name} does not exist.")
        if not isinstance(file, (bytes, bytearray, memoryview)) and Path(os.fspath(file)).expanduser().resolve() == target.resolve():
            raise InputRefusedError("The output path is the input itself. Write the redacted PDF to a new file.")
        result = self.redact_pdf(
            file,
            filename=filename,
            rules=rules,
            terms=terms,
            regions=regions,
            exemption=exemption,
            fill=fill,
            allow_undecodable_text=allow_undecodable_text,
        )
        if result.verdict == "refused" or result.pdf is None:
            raise NotWrittenError(result.summary(output=target.name), result)
        if target.exists() and (not overwrite or not _replaceable_pdf(target)):  # it may have changed while the check ran
            raise InputRefusedError(f"{target.name} changed while the check ran and is not a PDF to replace: nothing was written over it.")
        write_new(target, result.pdf, overwrite=overwrite)
        return result

    # --- the run, on either destination ----------------------------------------------------------------------

    def _read(self, file: FileInput, filename: str | None, *, default_name: str) -> tuple[bytes, str]:
        if isinstance(file, (bytes, bytearray, memoryview)):
            data = bytes(file)
            name = filename or default_name
        else:
            path = Path(os.fspath(file)).expanduser()
            name = filename or path.name
            try:
                info = path.stat()
            except OSError as err:
                raise InputRefusedError(f"{name} cannot be read ({err.strerror or err}).") from err
            if not stat.S_ISREG(info.st_mode):
                raise InputRefusedError(f"{name} is not a regular file.")
            if info.st_size > self.max_bytes:
                raise InputRefusedError(f"{name} is {info.st_size} bytes, more than the {self.max_bytes} this guard sends.")
            try:
                data = path.read_bytes()
            except OSError as err:
                raise InputRefusedError(f"{name} cannot be read ({err.strerror or err}).") from err
        if not data:
            raise InputRefusedError(f"{name} is empty.")
        if len(data) > self.max_bytes:
            raise InputRefusedError(f"{name} is {len(data)} bytes, more than the {self.max_bytes} this guard sends.")
        return data, name

    @staticmethod
    def _region(region: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(region, Mapping):
            raise TypeError('A region is {"page": N, "bbox_pt": [x0, y0, x1, y1]}.')
        unknown = sorted(str(member) for member in region if member not in ("page", "bbox_pt", "exemption"))
        if unknown:
            # Nothing dropped in silence: a misspelt exemption would redact under none.
            raise ValueError(f"A region takes page, bbox_pt and exemption, and no {', '.join(unknown)}.")
        page = region.get("page")
        box = region.get("bbox_pt")
        if not isinstance(page, int) or isinstance(page, bool) or page < 1:
            raise ValueError("A region's page is a whole number from 1.")
        if (
            not isinstance(box, (list, tuple))
            or len(box) != 4
            or not all(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) for value in box)
        ):
            raise ValueError("A region's bbox_pt is four numbers: x0, y0, x1, y1 in the page's own units.")
        out: dict[str, Any] = {"page": page, "bbox_pt": [float(value) for value in box]}
        if region.get("exemption") is not None:
            out["exemption"] = region["exemption"]
        return out

    def _run(
        self,
        model: str,
        data: bytes,
        *,
        filename: str,
        content_type: str,
        options: Mapping[str, Any] | None,
        output: str,
    ) -> _Answer:
        """One check, run by the SDK's own check for its pack, which holds the answer to its custody record and to the
        request it sent on every runtime before it returns: nothing is held again here. On the Cloud API the check holds
        one of the guard's ``max_concurrency`` slots while it runs."""
        asked = dict(options or {})
        client = self.client
        wait: dict[str, Any] = {"wait_timeout": self.wait_timeout, "poll_interval": self.poll_interval} if self.where == "cloud" else {}
        runs: dict[str, Callable[[], Analysis]] = {
            DOC_FORENSICS: lambda: client.audit_pdf(data, filename=filename, evidence_text=bool(asked.get("evidence_text", False)), **wait),
            OFFICE_FORENSICS: lambda: client.audit_office(data, filename=filename, content_type=content_type, **wait),
            AGENT_PAYLOAD_CDR: lambda: client.sanitize_payload(
                data, as_text=asked.get("input") == "text", image_hosts=asked.get("image_hosts"), plain=asked.get("plain"),
                tool_pin=asked.get("tool_pin"), **wait,
            ),  # fmt: skip
            DOC_REDACT: lambda: client.redact_pdf(
                data, filename=filename, rules=asked.get("rules"), terms=asked.get("deny_terms"), regions=asked.get("regions"),
                exemption=asked.get("exemption"), fill=asked.get("fill"), allow_undecodable_text=asked.get("allow_undecodable_text"), **wait,
            ),  # fmt: skip
        }
        try:
            if self.where == "cloud":
                with self._cloud_slots:
                    analysis = runs[model]()
            else:
                analysis = runs[model]()
        except milliframe.JobFailedError as err:
            raise JobFailedError(str(err), job_id=err.job_id, code=err.code or "failed", retryable=err.retryable) from None
        except VerificationError as err:
            raise UnverifiedAnswerError(f"The answer does not hold to its custody record, so nothing from it is used: {err}", err.problems) from None
        name = PAYLOAD_OUTPUTS.get(model)
        if analysis.payload is not None and analysis.payload.name != name:
            raise UnverifiedAnswerError(f"{model} hands on {name}, and the answer handed back {analysis.payload.name}.")
        receipt = analysis.job.custody if analysis.job is not None else analysis.event.custody
        if receipt is None:  # pragma: no cover - the SDK's checks refuse an answer with no record
            raise UnverifiedAnswerError("The answer carries no custody record, so it cannot be vouched for.")
        held = {"input", "request", "result"} | ({"events_jsonl"} if analysis.job is not None else set())
        if analysis.payload is not None:
            held.add(analysis.payload.name)
        return _Answer(
            event=analysis.event,
            receipt=receipt,
            job=analysis.job,
            checked=("receipt",) + tuple(sorted(held)),
            delivered=analysis.payload.data if analysis.payload is not None else None,
        )

    # --- answers ---------------------------------------------------------------------------------------------

    def _custody(self, answer: _Answer, extra: Sequence[str] = ()) -> Custody:
        receipt = answer.receipt
        return Custody(
            digest_sha256=receipt.digest_sha256,
            input_sha256=receipt.input_sha256,
            signer_kind=receipt.signer_kind,
            signed=receipt.is_signed,
            checked=answer.checked + tuple(name for name in extra if name not in answer.checked),
            job_id=answer.job.job_id if answer.job is not None else None,
            receipt=dict(receipt.raw),
        )

    def _check(self, model: str, answer: _Answer) -> Check:
        event = answer.event
        return Check(
            model=model,
            model_version=event.model_versions.get(model),
            verdict=event.fused_verdict,
            ok=event.ok,
            recommended_action=event.recommended_action,
            findings=_findings(event, model),
            details=dict(event.models.get(model) or {}),
            custody=self._custody(answer),
            where=self.where,
            event=event,
        )

    def _sanitized(self, data: bytes, answer: _Answer) -> Sanitized:
        event = answer.event
        details = dict(event.models.get(AGENT_PAYLOAD_CDR) or {})
        verdict = details.get("verdict")
        if verdict not in ("pass", "sanitized", "quarantine"):
            raise GuardError(f"agent-payload-cdr answered a verdict this client does not know: {verdict!r}.")
        removed = tuple(
            Removal(
                code=str(action.get("code")),
                kind=str(action.get("kind")),
                json_pointer=str(action.get("json_pointer", "")),
                byte_offset=int(action.get("byte_offset", 0)),
                length=int(action.get("bytes", 0)),
                items=int(action.get("items", 0)),
            )
            for action in details.get("actions") or []
            if isinstance(action, Mapping)
        )
        payload: bytes | None = None
        extra: list[str] = []
        if verdict != "quarantine":
            rebuilt = rebuild_payload(data, details)
            digest = sha256_bytes(rebuilt)
            stated = details.get("sanitized", {}).get("sha256") if isinstance(details.get("sanitized"), Mapping) else None
            bound = (answer.receipt.outputs_sha256 or {}).get(PAYLOAD_OUTPUTS[AGENT_PAYLOAD_CDR])
            if verdict == "sanitized" and (stated is None or bound is None):
                raise UnverifiedAnswerError("The answer does not state the sanitized payload's digest, so it is not handed on.")
            for expected in (stated, bound):
                if expected is not None and not hmac.compare_digest(digest, str(expected)):
                    raise UnverifiedAnswerError("The rebuilt payload does not match the digest the answer states for it.")
            if answer.delivered is not None and answer.delivered != rebuilt:
                raise UnverifiedAnswerError("The payload the server handed back is not the input with the listed removals taken out.")
            if bound is not None:
                extra.append(PAYLOAD_OUTPUTS[AGENT_PAYLOAD_CDR])
            payload = rebuilt
        return Sanitized(
            verdict=verdict,
            fused_verdict=event.fused_verdict,
            payload=payload,
            removed=removed,
            findings=_findings(event, AGENT_PAYLOAD_CDR),
            details=details,
            custody=self._custody(answer, extra),
            where=self.where,
            model_version=event.model_versions.get(AGENT_PAYLOAD_CDR),
            event=event,
        )

    def _redaction(self, answer: _Answer) -> Redaction:
        event = answer.event
        details = dict(event.models.get(DOC_REDACT) or {})
        verdict = details.get("verdict")
        if verdict not in ("redacted", "sanitized", "review", "refused"):
            raise GuardError(f"doc-redact answered a verdict this client does not know: {verdict!r}.")
        output = details.get("output") if isinstance(details.get("output"), Mapping) else None
        stated = output.get("sha256") if output is not None else None
        bound = (answer.receipt.outputs_sha256 or {}).get(PAYLOAD_OUTPUTS[DOC_REDACT])
        if stated is not None and bound is not None and stated != bound:
            raise UnverifiedAnswerError("The answer and its custody record state two digests for the redacted PDF.")
        pdf = answer.delivered
        if pdf is not None and stated is not None and not hmac.compare_digest(sha256_bytes(pdf), str(stated)):
            raise UnverifiedAnswerError("The redacted PDF the server handed back does not match the digest the answer states.")
        areas = tuple(dict(area) for area in details.get("redactions") or [] if isinstance(area, Mapping))
        return Redaction(
            verdict=verdict,
            fused_verdict=event.fused_verdict,
            pdf=pdf,
            pdf_sha256=stated or bound,
            areas=areas,
            findings=_findings(event, DOC_REDACT),
            details=details,
            custody=self._custody(answer),
            where=self.where,
            model_version=event.model_versions.get(DOC_REDACT),
            event=event,
        )
