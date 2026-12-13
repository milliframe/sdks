"""HTTP client for the Milliframe Cloud API, self-hosted containers, and local Nano runtimes."""

from __future__ import annotations

import dataclasses
import functools
import hmac
import http.client
import itertools
import json
import mimetypes
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Literal, Mapping, NamedTuple, Sequence, overload

from ._multipart import MultipartError, form_data_boundary, read_form_data
from ._version import BASE_URL, LOCAL_SERVER_URL, USER_AGENT
from .errors import (
    ApiError,
    AuthenticationError,
    JobTimeoutError,
    LocalRuntimeError,
    MilliframeError,
    RateLimitError,
    ServiceUnavailableError,
    ValidationError,
    VerificationError,
    api_error_from_response,
)
from . import semantics
from .local import LocalNanoBackend, OnnxNanoBackend
from .semantics import Problem, codes_of
from .types import (
    MAX_MEDIA_DURATION_SEC,
    Accept,
    Analysis,
    BatchJob,
    CustodyReceipt,
    InferenceEvent,
    Payload,
    Quote,
    Status,
    UploadTarget,
    normalize_models,
    validate_media_kind,
    validate_mode,
    validate_output,
)
from .verification import (
    RESULT_OUTPUT_KEY,
    _verify_custody,
    canonical_json,
    compute_params_sha256,
    sha256_bytes,
)

_VALID_RUNTIMES = ("cloud", "self_hosted", "local_nano")
_RETRYABLE_STATUS_CODES = (429, 502, 503, 504)
#: The host a request over a Unix socket names: the socket, not the name, decides where it goes.
_UNIX_SOCKET_BASE_URL = "http://localhost"
_VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".ts", ".mts", ".m2ts", ".mpg", ".mpeg"}
_AUDIO_EXTS = {".wav", ".mp3", ".flac", ".ogg", ".oga", ".m4a", ".aac", ".opus", ".wma"}
_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp", ".gif", ".heic", ".avif"}
_DOCUMENT_EXTS = {".pdf", ".docx", ".xlsx", ".pptx", ".eml", ".dcm", ".ddd", ".geojson", ".dxf", ".json", ".txt"}


def _validate_http_url(url: str, *, label: str = "base_url") -> str:
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        raise MilliframeError(f"{url!r} is not an http or https address.")
    parsed = urllib.parse.urlsplit(url)
    if not parsed.netloc:
        raise MilliframeError(f"{label} {url!r} is missing a host.")
    return url.rstrip("/")


def _infer_media_kind(filename: str | None, content_type: str | None) -> str | None:
    if content_type:
        ct = content_type.split(";", 1)[0].strip().lower()
        if ct.startswith("video/"):
            return "video"
        if ct.startswith("audio/"):
            return "audio"
        if ct.startswith("image/"):
            return "image"
        if ct in ("application/pdf", "application/json", "application/dicom") or ct.startswith("text/"):
            return "document"
    if filename:
        ext = Path(filename).suffix.lower()
        if ext in _VIDEO_EXTS:
            return "video"
        if ext in _AUDIO_EXTS:
            return "audio"
        if ext in _IMAGE_EXTS:
            return "image"
        if ext in _DOCUMENT_EXTS:
            return "document"
    return None


def _guess_content_type(filename: str | None) -> str | None:
    if not filename:
        return None
    guessed, _ = mimetypes.guess_type(filename)
    return guessed


#: What a self-hosted server is asked for when the payload is wanted too: the answer in parts, which a server from
#: before payload delivery does not make; its JSON answer is then held to the same record, and refused where the event
#: binds a payload it did not hand back.
_PARTS_ACCEPT = "multipart/form-data, application/json;q=0.9"


class _HandedBack(NamedTuple):
    """A payload as a runtime handed it back, before it is held to the event: the name the runtime gave it (``None``
    where it names none: the CLI writes a file), its file name and media type where stated, its bytes."""

    name: str | None
    filename: str | None
    content_type: str | None
    data: bytes


class _SentRequest(NamedTuple):
    """What a call asked a self-hosted server to run, as the server read it: the packs it named (none where it named
    none, and the server ran every pack it mounts), the options as sent (parsed back from the header) and the mode."""

    models: tuple[str, ...]
    model_options: Any
    mode: str


#: A server runs the packs a call names in that order, and where it names none every pack it mounts, in the order it
#: mounted them. No event states that order, so a request that named no pack is held in each order of the packs the
#: event states, up to this many packs (720 orders).
_MAX_UNNAMED_PACKS = 6


def _options_header(model_options: Mapping[str, Any]) -> str:
    """``model_options`` as the ``x-mf-model-options`` header carries them: JSON in visible ASCII, every other character
    escaped (``\\u00e9``), since a header value holds no other. A term in any script reaches the server as written.
    ``json.dumps`` writes ASCII by default and escapes every character outside space to tilde, a delete included."""
    return json.dumps(dict(model_options), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _request_problems(event_raw: Mapping[str, Any], request: _SentRequest, output: str) -> list[str]:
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
        if len(packs) > _MAX_UNNAMED_PACKS:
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


def _verification_error(message: str, problems: Sequence[Problem]) -> VerificationError:
    return VerificationError(message, problems=tuple(problem.message for problem in problems), codes=codes_of(problems))


def _held_to_custody(
    event_raw: Any,
    handed: _HandedBack | None,
    input_bytes: bytes | None,
    *,
    source: str,
    request: _SentRequest | None = None,
    output: str = "both",
    payload_asked: bool = True,
    input_file: Path | None = None,
) -> Analysis:
    """The event and the payload ``source`` handed back, held to the event's own custody record and to what it says.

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
            raise _verification_error(f"The answer of {source} contradicts itself.", said)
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
    if handed is not None and input_bytes is not None and handed.data == input_bytes and event_raw.get("fused_verdict") != "ok":
        # A transformed answer never hands its input back as the output; a clean pass-through (an ok verdict) may.
        problems.append(
            Problem(semantics.INPUT_AS_OUTPUT, f"The payload {source} handed back is the input itself, byte for byte.")
        )
    try:
        check, found = _verify_custody(
            dict(event_raw),
            input_bytes=input_bytes,
            input_file=input_file if input_bytes is None else None,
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
        problems.extend(Problem(semantics.REQUEST_MISMATCH, said) for said in _request_problems(event_raw, request, output))
    if problems:
        raise _verification_error(headline or f"The answer of {source} does not hold to its own custody record.", problems)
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


def _check_bounds(label: str, value: Any, low: int, high: int) -> None:
    """A whole-number request member within the bounds the API holds it to, said before anything is sent."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValidationError(f"{label} must be a whole number from {low} to {high}.", code="invalid_request")


def _check_positive(label: str, value: Any, high: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= high:
        raise ValidationError(f"{label} must be a number above 0 and at most {high:g}.", code="invalid_request")


def _accept_member(accept: Accept | Mapping[str, Any]) -> dict[str, Any]:
    """``accept`` as the API reads it: consent to one quote, given in so many words, with a ceiling."""
    if isinstance(accept, Accept):
        return accept.to_dict()
    if not isinstance(accept, Mapping):
        raise ValidationError("accept is quote.accept(consent=True, ceiling=...).", code="invalid_request")
    return Accept(
        quote_id=accept.get("quote_id"),  # type: ignore[arg-type]
        consent=accept.get("consent"),  # type: ignore[arg-type]
        ceiling_usd=accept.get("ceiling_usd"),  # type: ignore[arg-type]
    ).to_dict()


def _event_members(event: InferenceEvent | Mapping[str, Any]) -> Mapping[str, Any]:
    """An event as it is stated, whether read from an answer or built in code (a local runner's)."""
    if isinstance(event, Mapping):
        return event
    if event.raw:
        return event.raw
    return dataclasses.asdict(event)


def _receipt_members(receipt: CustodyReceipt) -> dict[str, Any]:
    """A receipt as it is stated, whether read from an answer or built in code."""
    if receipt.raw:
        return dict(receipt.raw)
    return {
        "digest_sha256": receipt.digest_sha256,
        "input_sha256": receipt.input_sha256,
        "output_sha256": receipt.output_sha256,
        "outputs_sha256": receipt.outputs_sha256,
        "bundle_sha256s": receipt.bundle_sha256s,
        "pipeline_sha256s": receipt.pipeline_sha256s,
        "params_sha256": receipt.params_sha256,
        "signer_kind": receipt.signer_kind,
        "signing_key_id": receipt.signing_key_id,
        "signature": receipt.signature,
        "signed_at_utc": receipt.signed_at_utc,
    }


def _certificate_problem(data: bytes, receipt: CustodyReceipt) -> str | None:
    """Why downloaded audit-certificate bytes are not the job's own receipt (the API serves the same object), or None."""
    try:
        stated = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return "it is not JSON."
    if not isinstance(stated, dict):
        return "it is not a JSON object."
    try:
        same = canonical_json(stated) == canonical_json(_receipt_members(receipt))
    except ValueError as err:
        return f"it has no canonical form ({err})."
    return None if same else "its members differ from the receipt the job carries."


def _read_local_input(
    file: str | Path | bytes | bytearray | memoryview,
    *,
    filename: str | None = None,
) -> tuple[bytes, str, Path | None]:
    if isinstance(file, (bytes, bytearray, memoryview)):
        return bytes(file), filename or "input.bin", None
    path = Path(file)
    if not path.is_file():
        raise ValidationError(f"Input file does not exist: {path}", code="invalid_request")
    return path.read_bytes(), filename or path.name, path


def status(*, base_url: str = BASE_URL, timeout: float = 10.0) -> Status:
    """Ask the API whether it is open: one GET request to ``/v1/status``.

    Nothing about you or your machine is sent beyond what any HTTP request
    carries. Raises :class:`MilliframeError` if the API cannot be reached or
    answers with anything but a status.
    """
    if not isinstance(base_url, str) or not base_url.startswith(("https://", "http://")):
        raise MilliframeError(f"{base_url!r} is not an http or https address.")
    url = base_url.rstrip("/") + "/v1/status"
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read()
    except urllib.error.HTTPError as error:
        raise MilliframeError(f"{url} answered with HTTP {error.code}.") from error
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise MilliframeError(f"{url} could not be reached: {reason}") from error

    try:
        body = json.loads(raw)
    except ValueError as error:
        raise MilliframeError(f"{url} did not answer with JSON.") from error
    if (
        not isinstance(body, dict)
        or not isinstance(body.get("status"), str)
        or not isinstance(body.get("message"), str)
    ):
        raise MilliframeError(f"{url} answered without a status.")
    return Status.from_dict(body, require_message=True)


class _UnixSocketConnection(http.client.HTTPConnection):
    """HTTP/1.1 whose transport is a Unix domain socket: what ``mf-server --unix PATH`` listens on."""

    def __init__(self, socket_path: str, host: str, **kwargs: Any) -> None:
        super().__init__(host, **kwargs)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if isinstance(self.timeout, (int, float)):
                sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class _UnixSocketHandler(urllib.request.HTTPHandler):
    def __init__(self, socket_path: str) -> None:
        super().__init__()
        self._socket_path = socket_path

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(functools.partial(_UnixSocketConnection, self._socket_path), req)  # type: ignore[arg-type]


def _unix_socket_opener(socket_path: str) -> Callable[..., Any]:
    """``urlopen`` over one Unix socket. No proxy is ever consulted: a proxy cannot reach a socket file."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _UnixSocketHandler(socket_path)).open


#: An upload goes out in pieces of this size, each under the request timeout by itself.
_UPLOAD_PIECE_BYTES = 256 * 1024


def _in_pieces(data: bytes) -> Iterator[bytes]:
    view = memoryview(data)
    for start in range(0, len(view), _UPLOAD_PIECE_BYTES):
        yield bytes(view[start : start + _UPLOAD_PIECE_BYTES])


class Client:
    """Unified Milliframe client for Cloud API, self-hosted containers, and local Nano."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        runtime: str = "cloud",
        timeout: float = 30.0,
        local_backend: LocalNanoBackend | None = None,
        max_retries: int = 2,
        retry_backoff_sec: float = 0.5,
        headers: Mapping[str, str] | None = None,
        unix_socket: str | os.PathLike[str] | None = None,
    ) -> None:
        if runtime not in _VALID_RUNTIMES:
            raise ValidationError(
                f"runtime must be one of {', '.join(_VALID_RUNTIMES)}, got {runtime!r}.",
                code="invalid_request",
            )
        if timeout <= 0:
            raise ValidationError("timeout must be a positive number of seconds.", code="invalid_request")
        if max_retries < 0:
            raise ValidationError("max_retries must be >= 0.", code="invalid_request")
        if unix_socket is not None:
            if runtime != "self_hosted":
                raise ValidationError(
                    "unix_socket is for a self-hosted server (runtime='self_hosted'); the Cloud API is reached over HTTPS.",
                    code="invalid_request",
                )
            if not hasattr(socket, "AF_UNIX"):
                raise ValidationError("Unix sockets are not available on this platform.", code="invalid_request")
            unix_socket = os.fspath(unix_socket)
            if not isinstance(unix_socket, str) or not unix_socket:
                raise ValidationError("unix_socket must be the path of a socket file.", code="invalid_request")

        #: The socket ``mf-server --unix`` listens on, when requests go there instead of to a TCP address.
        self.unix_socket: str | None = unix_socket
        self._socket_open = _unix_socket_opener(unix_socket) if unix_socket is not None else None
        self.runtime = runtime
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.retry_backoff_sec = float(retry_backoff_sec)
        self._extra_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self._local_backend: LocalNanoBackend = local_backend or OnnxNanoBackend()

        resolved_key = api_key if api_key is not None else os.environ.get("MILLIFRAME_API_KEY")
        self._api_key: str | None = resolved_key.strip() if isinstance(resolved_key, str) and resolved_key.strip() else None

        env_base = os.environ.get("MILLIFRAME_BASE_URL")
        if base_url is not None:
            resolved_base = base_url
        elif env_base and runtime != "local_nano":
            resolved_base = env_base
        elif runtime == "self_hosted":
            resolved_base = LOCAL_SERVER_URL
        else:
            resolved_base = BASE_URL

        self.base_url = _validate_http_url(resolved_base) if runtime != "local_nano" else resolved_base.rstrip("/")

    @classmethod
    def from_local_server(
        cls,
        base_url: str | None = None,
        *,
        unix_socket: str | os.PathLike[str] | None = None,
        timeout: float = 60.0,
        headers: Mapping[str, str] | None = None,
        max_retries: int = 1,
    ) -> Client:
        """Create a client configured for a local self-hosted Milliframe HTTP server.

        ``base_url`` is the server's TCP address (default ``http://127.0.0.1:8080``). ``unix_socket`` is
        instead the socket file ``mf-server --unix PATH`` listens on: a container started with
        ``--network=none`` and that folder mounted then answers a process on the host, with no network
        at all. Over a socket ``base_url`` only names the ``Host`` header (default ``http://localhost``).
        """
        if base_url is None:
            base_url = _UNIX_SOCKET_BASE_URL if unix_socket is not None else LOCAL_SERVER_URL
        return cls(
            api_key=None,
            base_url=base_url,
            runtime="self_hosted",
            timeout=timeout,
            max_retries=max_retries,
            headers=headers,
            unix_socket=unix_socket,
        )

    @property
    def local_backend(self) -> LocalNanoBackend | None:
        """The backend a ``runtime="local_nano"`` client runs files through (:class:`SubprocessMfBackend` for the
        Milliframe CLI), or ``None`` on the Cloud API and a self-hosted server."""
        return self._local_backend if self.runtime == "local_nano" else None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def _require_api_key(self) -> str:
        if not self._api_key:
            raise AuthenticationError(
                "An API key is required for hosted Cloud API calls. "
                "Pass api_key=... or set the MILLIFRAME_API_KEY environment variable.",
                status_code=401,
                code="missing_api_key",
            )
        return self._api_key

    def _build_headers(
        self,
        *,
        authenticated: bool,
        content_type: str | None = None,
        accept: str = "application/json",
        extra: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        hdrs: dict[str, str] = {"Accept": accept, "User-Agent": USER_AGENT}
        hdrs.update(self._extra_headers)
        if content_type is not None:
            hdrs["Content-Type"] = content_type
        if authenticated:
            hdrs["Authorization"] = f"Bearer {self._require_api_key()}"
        if extra:
            hdrs.update(extra)
        return hdrs

    def _request_raw(
        self,
        method: str,
        url: str,
        *,
        body: bytes | Iterable[bytes] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        retryable: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        _validate_http_url(url, label="url")
        attempts = (self.max_retries + 1) if retryable else 1
        req_timeout = self.timeout if timeout is None else float(timeout)
        # Over the Unix socket go only the server's own addresses; any other (a presigned link) is reached as usual.
        over_socket = self._socket_open is not None and urllib.parse.urlsplit(url)[:2] == urllib.parse.urlsplit(self.base_url)[:2]
        open_url = self._socket_open if over_socket and self._socket_open is not None else urllib.request.urlopen
        where = f" over the Unix socket {self.unix_socket}" if over_socket else ""

        for attempt in range(attempts):
            request = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
            try:
                with open_url(request, timeout=req_timeout) as response:  # noqa: S310
                    resp_headers = {k.lower(): v for k, v in response.headers.items()}
                    return int(response.status), resp_headers, response.read()
            except urllib.error.HTTPError as err:
                raw_err = err.read() if hasattr(err, "read") else b""
                resp_headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else ())}
                api_err = api_error_from_response(int(err.code), raw_err, url=url, headers=resp_headers)
                # `not_open` is a state of the service, not a blip: asking again in a second changes nothing.
                transient = not (isinstance(api_err, ServiceUnavailableError) and api_err.code == "not_open")
                if retryable and transient and attempt + 1 < attempts and err.code in _RETRYABLE_STATUS_CODES:
                    delay = (
                        api_err.retry_after
                        if isinstance(api_err, RateLimitError) and api_err.retry_after is not None
                        else self.retry_backoff_sec * (2**attempt)
                    )
                    time.sleep(min(delay, 30.0))
                    continue
                raise api_err from err
            except (urllib.error.URLError, OSError) as err:
                if retryable and attempt + 1 < attempts:
                    time.sleep(min(self.retry_backoff_sec * (2**attempt), 30.0))
                    continue
                reason = getattr(err, "reason", err)
                raise MilliframeError(f"{url} could not be reached{where}: {reason}") from err

        raise MilliframeError(f"{url} failed after {attempts} attempts.")

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, Any] | None = None,
        raw_body: bytes | None = None,
        authenticated: bool = False,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        retryable: bool = False,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        url = self.base_url + path
        body_bytes = raw_body
        resolved_ct = content_type
        if json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            resolved_ct = resolved_ct or "application/json"
        headers = self._build_headers(
            authenticated=authenticated,
            content_type=resolved_ct,
            extra=extra_headers,
        )
        code, _resp_headers, raw = self._request_raw(
            method,
            url,
            body=body_bytes,
            headers=headers,
            timeout=timeout,
            retryable=retryable,
        )
        try:
            return code, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as err:
            raise MilliframeError(f"{url} did not answer with valid JSON.") from err

    def status(self) -> Status:
        """Query ``GET /v1/status`` (or local runtime readiness for ``local_nano``)."""
        if self.runtime == "local_nano":
            return self._local_backend.status()
        _, payload = self._request_json("GET", "/v1/status", authenticated=False, retryable=True)
        require_msg = self.runtime == "cloud"
        try:
            return Status.from_dict(payload, require_message=require_msg)
        except ValueError as err:
            raise MilliframeError(f"{self.base_url}/v1/status answered without a status.") from err

    def health(self) -> dict[str, Any]:
        """Query ``GET /health`` on the configured Cloud or self-hosted endpoint."""
        if self.runtime == "local_nano":
            state = self._local_backend.status()
            return {"status": state.status, "delivery_mode": "local_nano"}
        _, payload = self._request_json("GET", "/health", authenticated=False, retryable=True)
        if not isinstance(payload, dict):
            raise MilliframeError(f"{self.base_url}/health did not answer with a JSON object.")
        return payload

    def create_upload(
        self,
        *,
        filename: str,
        size_bytes: int,
        content_type: str | None = None,
    ) -> UploadTarget:
        """Request a presigned direct-to-storage upload URL via ``POST /v1/uploads``."""
        if self.runtime != "cloud":
            raise ValidationError(
                "create_upload() is only supported for runtime='cloud'.",
                code="invalid_request",
            )
        if not isinstance(filename, str) or not filename.strip():
            raise ValidationError("filename must be a non-empty string.", code="invalid_request")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 1:
            raise ValidationError("size_bytes must be a positive integer.", code="invalid_request")

        body: dict[str, Any] = {"filename": filename, "size_bytes": size_bytes}
        if content_type is not None:
            body["content_type"] = content_type
        _, payload = self._request_json(
            "POST",
            "/v1/uploads",
            json_body=body,
            authenticated=True,
            retryable=True,
        )
        try:
            return UploadTarget.from_dict(payload)
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError("POST /v1/uploads returned an unexpected payload.") from err

    def upload_file(
        self,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str | None = None,
        content_type: str | None = None,
    ) -> UploadTarget:
        """Create a presigned upload link and ``PUT`` the file with exact signed headers."""
        raw_bytes, resolved_name, _ = _read_local_input(file, filename=filename)
        if not raw_bytes:
            raise ValidationError("Cannot upload an empty 0-byte file.", code="invalid_request")
        resolved_ct = content_type if content_type is not None else _guess_content_type(resolved_name)
        target = self.create_upload(
            filename=resolved_name,
            size_bytes=len(raw_bytes),
            content_type=resolved_ct,
        )

        # Send only the signed headers required by the presigned URL (never leak Authorization).
        put_headers: dict[str, str] = dict(target.upload_headers)
        put_headers.setdefault("Content-Length", str(len(raw_bytes)))
        if put_headers["Content-Length"] != str(len(raw_bytes)):
            raise MilliframeError(
                f"Presigned upload Content-Length ({put_headers['Content-Length']}) does not match payload size ({len(raw_bytes)})."
            )

        # In pieces: `timeout` is then how long one piece may stall, and never the cap of a whole upload
        # (handed over whole, a clip that takes longer than `timeout` to send could not be sent at all).
        self._request_raw(
            target.upload_method,
            target.upload_url,
            body=_in_pieces(raw_bytes),
            headers=put_headers,
            retryable=False,
        )
        return target

    def create_quote(
        self,
        *,
        request_id: str,
        media_kind: str,
        model: str | None = None,
        models: Sequence[str] | None = None,
        model_versions: Mapping[str, str] | None = None,
        duration_sec: float | None = None,
        source_fps: float | None = None,
        sandbox: bool | None = None,
    ) -> Quote:
        """Price one Cloud job before anything is uploaded, via ``POST /v1/quotes``. Nothing is held.

        ``request_id`` (8 to 200 characters) is your own name for the quote: asking again with the same one and the same
        request answers with the first quote. Video and audio state their length (``duration_sec``, at most four hours,
        14400 s) and may state their frame rate (``source_fps``); an image, a document or a 3D asset states neither.
        Agree with ``quote.accept(consent=True, ceiling=...)`` and pass that to :meth:`create_job` (``accept=...``).
        """
        if self.runtime != "cloud":
            raise ValidationError("create_quote() requires runtime='cloud'.", code="invalid_request")
        if not isinstance(request_id, str) or not 8 <= len(request_id) <= 200:
            raise ValidationError("request_id must be between 8 and 200 characters.", code="invalid_idempotency_key")
        validate_media_kind(media_kind)
        resolved_models, resolved_versions = normalize_models(model=model, models=models, model_versions=model_versions)
        entries = [f"{name}@{resolved_versions[name]}" if resolved_versions and name in resolved_versions else name for name in resolved_models]
        body: dict[str, Any] = {"request_id": request_id, "media_kind": media_kind, "models": entries}
        if media_kind in ("video", "audio"):
            if duration_sec is None:
                raise ValidationError(f"A {media_kind} quote states the media's length: pass duration_sec.", code="invalid_request")
            _check_positive("duration_sec", duration_sec, MAX_MEDIA_DURATION_SEC)
            body["duration_sec"] = duration_sec
            if source_fps is not None:
                _check_positive("source_fps", source_fps, 1000)
                body["source_fps"] = source_fps
        elif duration_sec is not None or source_fps is not None:
            raise ValidationError(
                f"A {media_kind} is metered by the scan: duration_sec and source_fps are for video and audio.",
                code="invalid_request",
            )
        if sandbox is not None:
            if not isinstance(sandbox, bool):
                raise ValidationError("sandbox must be True or False.", code="invalid_request")
            body["sandbox"] = sandbox
        _, answer = self._request_json(
            "POST",
            "/v1/quotes",
            json_body=body,
            authenticated=True,
            retryable=True,  # request_id makes asking again safe: the same request answers with the same quote
        )
        try:
            return Quote.from_dict(answer)
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError("POST /v1/quotes returned an unexpected payload.") from err

    def create_job(
        self,
        *,
        source_uri: str | None = None,
        file: str | Path | bytes | bytearray | memoryview | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        model: str | None = None,
        models: Sequence[str] | None = None,
        media_kind: str | None = None,
        model_versions: Mapping[str, str] | None = None,
        model_options: Mapping[str, Any] | None = None,
        preset: str | None = None,
        output: str = "both",
        chunk_sec: int | None = None,
        output_ttl_sec: int | None = None,
        webhook_url: str | None = None,
        max_duration_sec: int | None = None,
        sandbox: bool | None = None,
        idempotency_key: str | None = None,
        accept: Accept | Mapping[str, Any] | None = None,
    ) -> BatchJob:
        """Queue a Cloud batch job via ``POST /v1/analyze``.

        Accepts either ``source_uri`` (an existing ``r2://`` upload URI or presigned
        ``https://`` URL) or a local ``file`` path / raw ``bytes`` (which is uploaded
        automatically via ``POST /v1/uploads`` and direct ``PUT``).

        A job that is not free needs the caller's consent to its price: ``accept=quote.accept(consent=True,
        ceiling=...)`` from :meth:`create_quote`. Without it the API refuses the job (422 ``quote_required``); a
        Sandbox job needs none. ``max_duration_sec`` is at most four hours of media (14400 s) and ``output_ttl_sec``
        3600 to 78000 s, as the API holds them.
        """
        if self.runtime != "cloud":
            raise ValidationError(
                "create_job() requires runtime='cloud'. Use analyze() for self-hosted or local_nano runtimes.",
                code="invalid_request",
            )
        if source_uri is not None and file is not None:
            raise ValidationError("Pass either 'source_uri' or 'file', not both.", code="invalid_request")
        if source_uri is None and file is None:
            raise ValidationError("Either 'source_uri' or 'file' is required.", code="invalid_request")

        resolved_models, resolved_versions = normalize_models(
            model=model,
            models=models,
            model_versions=model_versions,
            default_model="pii-video",
        )
        validate_output(output)
        _check_bounds("chunk_sec", chunk_sec, 5, 300)
        _check_bounds("output_ttl_sec", output_ttl_sec, 3600, 78000)
        _check_bounds("max_duration_sec", max_duration_sec, 1, MAX_MEDIA_DURATION_SEC)

        if model_options is not None:
            if not isinstance(model_options, Mapping):
                raise ValidationError("model_options must be a mapping keyed by model ID.", code="invalid_request")
            unknown_opts = sorted(set(model_options) - set(resolved_models))
            if unknown_opts:
                raise ValidationError(
                    f"model_options references {unknown_opts[0]!r}, which is not in models.",
                    code="invalid_request",
                )

        resolved_source = source_uri
        inferred_name = filename
        inferred_ct = content_type
        if file is not None:
            raw_bytes, resolved_name, _ = _read_local_input(file, filename=filename)
            inferred_name = resolved_name
            inferred_ct = content_type if content_type is not None else _guess_content_type(resolved_name)
            uploaded = self.upload_file(raw_bytes, filename=resolved_name, content_type=inferred_ct)
            resolved_source = uploaded.source_uri
        elif inferred_name is None and resolved_source:
            inferred_name = urllib.parse.urlsplit(resolved_source).path

        resolved_kind = media_kind or _infer_media_kind(inferred_name, inferred_ct)
        if resolved_kind is None:
            raise ValidationError(
                "Could not infer media_kind from filename or content_type; pass media_kind='video'|'audio'|'image'|'document'.",
                code="invalid_request",
            )
        validate_media_kind(resolved_kind)

        body: dict[str, Any] = {
            "models": resolved_models,
            "media_kind": resolved_kind,
            "source_uri": resolved_source,
            "output": output,
        }
        if resolved_versions:
            body["model_versions"] = resolved_versions
        if model_options:
            body["model_options"] = dict(model_options)
        if preset is not None:
            body["preset"] = preset
        if chunk_sec is not None:
            body["chunk_sec"] = chunk_sec
        if output_ttl_sec is not None:
            body["output_ttl_sec"] = output_ttl_sec
        if webhook_url is not None:
            body["webhook_url"] = webhook_url
        if max_duration_sec is not None:
            body["max_duration_sec"] = max_duration_sec
        if sandbox is not None:
            body["sandbox"] = sandbox
        if accept is not None:
            body["accept"] = _accept_member(accept)

        extra_headers: dict[str, str] = {}
        if idempotency_key is not None:
            if not 8 <= len(idempotency_key) <= 200:
                raise ValidationError(
                    "idempotency_key must be between 8 and 200 characters.",
                    code="invalid_idempotency_key",
                )
            extra_headers["Idempotency-Key"] = idempotency_key

        _, payload = self._request_json(
            "POST",
            "/v1/analyze",
            json_body=body,
            authenticated=True,
            extra_headers=extra_headers or None,
            retryable=idempotency_key is not None,
        )
        return self._parse_job_response(payload)

    @staticmethod
    def _parse_job_response(payload: Any) -> BatchJob:
        if not isinstance(payload, Mapping):
            raise MilliframeError("Expected a JSON object for batch job response.")
        if isinstance(payload.get("job"), Mapping):
            try:
                return BatchJob.from_dict(payload["job"], envelope=payload)
            except (KeyError, TypeError, ValueError) as err:
                raise MilliframeError("Malformed batch job response envelope.") from err
        try:
            return BatchJob.from_dict(payload)
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError("Malformed batch job response.") from err

    def list_jobs(self, *, limit: int = 20) -> list[BatchJob]:
        """List recent batch jobs via ``GET /v1/jobs``."""
        if self.runtime != "cloud":
            raise ValidationError("list_jobs() requires runtime='cloud'.", code="invalid_request")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValidationError("limit must be an integer between 1 and 100.", code="invalid_request")
        _, payload = self._request_json(
            "GET",
            f"/v1/jobs?limit={limit}",
            authenticated=True,
            retryable=True,
        )
        if not isinstance(payload, Mapping) or not isinstance(payload.get("jobs"), list):
            raise MilliframeError("GET /v1/jobs returned an unexpected payload.")
        return [BatchJob.from_dict(item) for item in payload["jobs"]]

    def get_job(self, job_id: str) -> BatchJob:
        """Fetch one batch job via ``GET /v1/jobs/{job_id}`` (with fresh output URLs)."""
        if self.runtime != "cloud":
            raise ValidationError("get_job() requires runtime='cloud'.", code="invalid_request")
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValidationError("job_id must be a non-empty string.", code="invalid_request")
        encoded_id = urllib.parse.quote(job_id.strip(), safe="")
        _, payload = self._request_json(
            "GET",
            f"/v1/jobs/{encoded_id}",
            authenticated=True,
            retryable=True,
        )
        return self._parse_job_response(payload)

    def get_receipt(self, job_id: str) -> CustodyReceipt:
        """Fetch the standalone custody receipt via ``GET /v1/jobs/{job_id}/receipt``."""
        if self.runtime != "cloud":
            raise ValidationError("get_receipt() requires runtime='cloud'.", code="invalid_request")
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValidationError("job_id must be a non-empty string.", code="invalid_request")
        encoded_id = urllib.parse.quote(job_id.strip(), safe="")
        _, payload = self._request_json(
            "GET",
            f"/v1/jobs/{encoded_id}/receipt",
            authenticated=True,
            retryable=True,
        )
        try:
            return CustodyReceipt.from_dict(payload)
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError("GET /v1/jobs/{job_id}/receipt returned an unexpected payload.") from err

    def wait_for_job(
        self,
        job_id: str,
        *,
        poll_interval: float = 1.0,
        max_poll_interval: float = 10.0,
        backoff_factor: float = 1.5,
        timeout: float = 600.0,
        raise_on_failure: bool = False,
    ) -> BatchJob:
        """Poll ``GET /v1/jobs/{job_id}`` with bounded backoff until terminal state."""
        if poll_interval <= 0 or max_poll_interval <= 0 or timeout <= 0:
            raise ValidationError("poll_interval, max_poll_interval, and timeout must be > 0.", code="invalid_request")
        if backoff_factor < 1.0:
            raise ValidationError("backoff_factor must be >= 1.0.", code="invalid_request")

        deadline = time.monotonic() + float(timeout)
        delay = float(poll_interval)

        while True:
            job = self.get_job(job_id)
            if job.is_terminal:
                if raise_on_failure and job.is_failed:
                    err_code = job.error.code if job.error else "job_failed"
                    err_msg = job.error.message if job.error else f"Job {job.job_id} failed."
                    raise ApiError(
                        f"Job {job.job_id} failed ({err_code}): {err_msg}",
                        code=err_code,
                        body=job.raw,
                    )
                return job

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise JobTimeoutError(
                    f"Timed out after {timeout}s waiting for job {job_id} (last status: {job.status})."
                )
            time.sleep(min(delay, remaining))
            delay = min(delay * backoff_factor, float(max_poll_interval))

    def download_output(
        self,
        url_or_job: str | BatchJob,
        *,
        destination: str | Path | None = None,
        artifact: str = "output_media",
        verify_digest: bool = True,
    ) -> bytes | Path:
        """Download a job artifact by :class:`BatchJob` (verified), or by URL (as it comes).

        From a :class:`BatchJob`, the job's custody receipt is verified before any request is sent: its digest, its
        structure and key family, the request it binds (the job's own), the Cloud signing boundary, and what the job
        says (a failed job hands nothing on). The artifact must then have a digest of its own in the receipt
        (``custody.outputs_sha256``; ``output_media`` may be bound as ``output_sha256``), and that digest must not be
        the input's own: an input bound as its own transformed output is refused. Any of these raises
        :class:`VerificationError` and nothing is requested. The bytes downloaded are held to that digest before they
        are returned or written (:class:`VerificationError` otherwise, and nothing is written); ``audit_certificate``
        is held to the job's own receipt. ``verify_digest=False`` skips only that last comparison, to inspect bytes
        that do not match; the receipt is verified all the same.

        A bare URL carries no receipt, so its bytes come back as they are: pass the job to have them verified.
        """
        expected_sha256: str | None = None
        certificate_of: CustodyReceipt | None = None
        if isinstance(url_or_job, BatchJob):
            # The receipt before the download: nothing is requested on a record that does not hold.
            url, expected_sha256 = self._verified_job_artifact(url_or_job, artifact)
            if artifact == "audit_certificate":
                certificate_of = url_or_job.custody
        else:
            url = url_or_job

        _validate_http_url(url, label="download_url")
        # Only forward API auth when fetching directly from the same API origin (e.g. /v1/jobs/{id}/receipt).
        same_origin = (
            self.runtime == "cloud"
            and self._api_key is not None
            and urllib.parse.urlsplit(url)[:2] == urllib.parse.urlsplit(self.base_url)[:2]
        )
        headers: dict[str, str] = {"User-Agent": USER_AGENT}
        if same_origin:
            headers["Authorization"] = f"Bearer {self._api_key}"

        _, _, data = self._request_raw("GET", url, headers=headers, retryable=True)

        # The digest before the bytes: nothing that fails is returned or written.
        if verify_digest and expected_sha256 is not None:
            actual = sha256_bytes(data)
            if not hmac.compare_digest(actual, expected_sha256):
                raise VerificationError(
                    f"Downloaded artifact {artifact!r} failed SHA-256 verification: "
                    f"expected {expected_sha256}, got {actual}.",
                    problems=(f"{artifact} is not the file the job's custody record binds",),
                    codes=(semantics.OUTPUT_MISMATCH,),
                )
        if verify_digest and certificate_of is not None:
            mismatch = _certificate_problem(data, certificate_of)
            if mismatch is not None:
                raise VerificationError(
                    f"The downloaded audit certificate is not the job's own receipt: {mismatch}",
                    problems=("audit_certificate is not the job's own custody record",),
                    codes=(semantics.OUTPUT_MISMATCH,),
                )

        if destination is not None:
            dest_path = Path(destination)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(data)
            return dest_path
        return data

    def _verified_job_artifact(self, job: BatchJob, artifact: str) -> tuple[str, str | None]:
        """Where ``artifact`` is and the digest its bytes must have, once the job's receipt holds: before any request."""
        if job.custody is None:
            raise VerificationError(
                f"Job {job.job_id} carries no custody receipt (status: {job.status}): nothing vouches for what it hands "
                "on, so nothing is downloaded.",
                problems=("the job has no custody record",),
                codes=(semantics.RECEIPT_MISSING,),
            )
        _, found = _verify_custody(job)
        # An output bound under the input's own digest is judged for the artifact asked for, below: another output's
        # does not keep the job's own record (its events) from being read.
        problems = [problem for problem in found if problem.code != semantics.INPUT_AS_OUTPUT]
        if problems:
            raise _verification_error(
                f"Job {job.job_id}'s custody receipt does not hold, so nothing is downloaded.", problems
            )
        url, digest = self._resolve_job_artifact(job, artifact)
        if artifact == "audit_certificate":
            return url, None
        if digest is None:
            raise VerificationError(
                f"Job {job.job_id}'s receipt binds no digest for {artifact!r}: nothing could vouch for its bytes, so "
                "nothing is downloaded.",
                problems=(f"outputs_sha256.{artifact} is not bound",),
                codes=(semantics.OUTPUT_UNBOUND,),
            )
        if hmac.compare_digest(digest, job.custody.input_sha256):
            # A job states no verdict of its own, so nothing here can show a clean pass-through: refused, strictly.
            raise VerificationError(
                f"Job {job.job_id} binds {artifact!r} under the input's own digest: the source stands in for its "
                "output, so nothing is downloaded.",
                problems=(f"outputs_sha256.{artifact} is the input's own digest",),
                codes=(semantics.INPUT_AS_OUTPUT,),
            )
        return url, digest

    @staticmethod
    def _resolve_job_artifact(job: BatchJob, artifact: str) -> tuple[str, str | None]:
        if job.artifacts is None:
            raise ValidationError(
                f"Job {job.job_id} has no downloadable artifacts (status: {job.status}).",
                code="artifacts_unavailable",
            )
        custody = job.custody
        outputs_sha = custody.outputs_sha256 if custody is not None else None

        if artifact == "output_media":
            url = job.artifacts.output_media_url
            digest = (outputs_sha.get("output_media") if outputs_sha else None) or (
                custody.output_sha256 if custody else None
            )
        elif artifact == "events_jsonl":
            url = job.artifacts.events_jsonl_url
            digest = outputs_sha.get("events_jsonl") if outputs_sha else None
        elif artifact == "audit_certificate":
            url = job.artifacts.audit_certificate_url
            digest = None
        else:
            url = None
            if job.artifacts.output_media_urls and artifact in job.artifacts.output_media_urls:
                url = job.artifacts.output_media_urls[artifact]
            elif job.artifacts.structured_urls and artifact in job.artifacts.structured_urls:
                url = job.artifacts.structured_urls[artifact]
            digest = outputs_sha.get(artifact) if outputs_sha else None

        if not url:
            raise ValidationError(
                f"Artifact {artifact!r} is not present on job {job.job_id}.",
                code="artifact_not_found",
            )
        return url, digest

    @overload
    def analyze(
        self,
        file: str | Path | bytes | bytearray | memoryview | None = None,
        *,
        source_uri: str | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        model: str | None = None,
        models: Sequence[str] | None = None,
        media_kind: str | None = None,
        mode: str = "enforce",
        output: str = "both",
        model_versions: Mapping[str, str] | None = None,
        model_options: Mapping[str, Any] | None = None,
        preset: str | None = None,
        chunk_sec: int | None = None,
        output_ttl_sec: int | None = None,
        webhook_url: str | None = None,
        max_duration_sec: int | None = None,
        sandbox: bool | None = None,
        idempotency_key: str | None = None,
        session_id: str | None = None,
        wait: bool = False,
        poll_interval: float = 1.0,
        wait_timeout: float = 600.0,
        output_dir: str | Path | None = None,
        payload: Literal[False] = False,
        accept: Accept | Mapping[str, Any] | None = None,
    ) -> InferenceEvent | BatchJob: ...

    @overload
    def analyze(
        self,
        file: str | Path | bytes | bytearray | memoryview | None = None,
        *,
        source_uri: str | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        model: str | None = None,
        models: Sequence[str] | None = None,
        media_kind: str | None = None,
        mode: str = "enforce",
        output: str = "both",
        model_versions: Mapping[str, str] | None = None,
        model_options: Mapping[str, Any] | None = None,
        preset: str | None = None,
        chunk_sec: int | None = None,
        output_ttl_sec: int | None = None,
        webhook_url: str | None = None,
        max_duration_sec: int | None = None,
        sandbox: bool | None = None,
        idempotency_key: str | None = None,
        session_id: str | None = None,
        wait: bool = False,
        poll_interval: float = 1.0,
        wait_timeout: float = 600.0,
        output_dir: str | Path | None = None,
        payload: Literal[True],
        accept: Accept | Mapping[str, Any] | None = None,
    ) -> Analysis: ...

    @overload
    def analyze(
        self,
        file: str | Path | bytes | bytearray | memoryview | None = None,
        *,
        source_uri: str | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        model: str | None = None,
        models: Sequence[str] | None = None,
        media_kind: str | None = None,
        mode: str = "enforce",
        output: str = "both",
        model_versions: Mapping[str, str] | None = None,
        model_options: Mapping[str, Any] | None = None,
        preset: str | None = None,
        chunk_sec: int | None = None,
        output_ttl_sec: int | None = None,
        webhook_url: str | None = None,
        max_duration_sec: int | None = None,
        sandbox: bool | None = None,
        idempotency_key: str | None = None,
        session_id: str | None = None,
        wait: bool = False,
        poll_interval: float = 1.0,
        wait_timeout: float = 600.0,
        output_dir: str | Path | None = None,
        payload: bool,
        accept: Accept | Mapping[str, Any] | None = None,
    ) -> InferenceEvent | BatchJob | Analysis: ...

    def analyze(
        self,
        file: str | Path | bytes | bytearray | memoryview | None = None,
        *,
        source_uri: str | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        model: str | None = None,
        models: Sequence[str] | None = None,
        media_kind: str | None = None,
        mode: str = "enforce",
        output: str = "both",
        model_versions: Mapping[str, str] | None = None,
        model_options: Mapping[str, Any] | None = None,
        preset: str | None = None,
        chunk_sec: int | None = None,
        output_ttl_sec: int | None = None,
        webhook_url: str | None = None,
        max_duration_sec: int | None = None,
        sandbox: bool | None = None,
        idempotency_key: str | None = None,
        session_id: str | None = None,
        wait: bool = False,
        poll_interval: float = 1.0,
        wait_timeout: float = 600.0,
        output_dir: str | Path | None = None,
        payload: bool = False,
        accept: Accept | Mapping[str, Any] | None = None,
    ) -> InferenceEvent | BatchJob | Analysis:
        """Analyze a file, raw bytes, or remote URI using the configured runtime.

        - ``runtime="local_nano"``: runs through the configured local backend and
          returns an :class:`InferenceEvent`.
        - ``runtime="self_hosted"``: posts raw bytes directly to ``POST /v1/analyze``
          with query/header options matching the local container server and returns
          an :class:`InferenceEvent`.
        - ``runtime="cloud"``: uploads local bytes via ``POST /v1/uploads`` -> ``PUT``
          (or uses ``source_uri``), submits ``POST /v1/analyze``, and returns a
          :class:`BatchJob` (polling to completion when ``wait=True``). A job that is
          not free carries ``accept=quote.accept(consent=True, ceiling=...)``
          (:meth:`create_quote`).

        Every event is held to what it says before it is returned (:mod:`milliframe.semantics`): ``ok`` is the boolean
        its verdict fixes, a refusal hands nothing on and recommends no release, no output is the input's own digest.
        An event from a self-hosted server or a local runtime that carries a receipt is held to it as well: its digest,
        its result, the input sent and, from a server, the request sent (its JSON answer binds ``output`` json).
        Anything that does not hold raises :class:`VerificationError` in place of a result.

        ``payload=True`` (a self-hosted server, or the local CLI through :class:`SubprocessMfBackend`) returns an
        :class:`Analysis`: the event, and what a pack handed on in place of the input (doc-redact's redacted PDF,
        agent-payload-cdr's sanitized message) as :class:`Payload`, or ``None`` where the event binds none. Before it is
        returned, the payload's SHA-256 is held to ``custody.outputs_sha256.<name>``, the event to its own result
        digest and custody digest, and the input to ``input_sha256``. From a self-hosted server, the request it was
        sent (packs, ``model_options``, ``mode``) is held to ``params_sha256`` too, so a document made from other
        options than yours is refused; doc-redact's terms are bound by their number, never hashed. Anything that does
        not hold raises :class:`VerificationError`. A Cloud job hands its payload on as an output of the job instead:
        ``download_output(job, artifact="redacted_pdf")``. On a self-hosted server ``output`` is not sent: the server
        answers with the event, and with the payload as well under ``payload=True``.
        """
        validate_mode(mode)
        validate_output(output)
        if not isinstance(payload, bool):
            raise ValidationError("payload must be True or False.", code="invalid_request")
        if accept is not None and self.runtime != "cloud":
            raise ValidationError(
                "accept is consent to a Cloud quote; a self-hosted server and a local runtime charge nothing.",
                code="invalid_request",
            )

        if self.runtime == "local_nano":
            if source_uri is not None:
                raise LocalRuntimeError(
                    "runtime='local_nano' analyzes local files or bytes only; remote source_uri is not supported."
                )
            if file is None:
                raise ValidationError("'file' (path or bytes) is required for local_nano analysis.", code="invalid_request")
            resolved_models, resolved_versions = normalize_models(
                model=model,
                models=models,
                model_versions=model_versions,
                default_model="pii-video",
            )
            data_bytes: bytes | None = None
            file_path: Path | None = None
            if isinstance(file, (bytes, bytearray, memoryview)):
                data_bytes = bytes(file)
            else:
                file_path = Path(file)
                if not file_path.is_file():
                    raise ValidationError(f"Input file does not exist: {file_path}", code="invalid_request")
            if payload:
                if output_dir is not None:
                    raise ValidationError(
                        "payload=True hands the payload back in the answer; output_dir writes it into a folder: pass one.",
                        code="invalid_request",
                    )
                event_raw, handed = self._local_backend.analyze_payload(
                    data=data_bytes,
                    file_path=file_path,
                    models=resolved_models,
                    model_versions=resolved_versions,
                    model_options=dict(model_options) if model_options else None,
                    mode=mode,
                    session_id=session_id,
                )
                input_bytes = data_bytes if data_bytes is not None else file_path.read_bytes()  # type: ignore[union-attr]
                back = None
                if handed is not None:
                    handed_name, handed_bytes = handed
                    back = _HandedBack(None, handed_name, _guess_content_type(handed_name), handed_bytes)
                return _held_to_custody(event_raw, back, input_bytes, source=type(self._local_backend).__name__)
            local_event = self._local_backend.analyze(
                data=data_bytes,
                file_path=file_path,
                models=resolved_models,
                model_versions=resolved_versions,
                model_options=dict(model_options) if model_options else None,
                mode=mode,
                output=output,
                output_dir=Path(output_dir) if output_dir is not None else None,
                session_id=session_id,
            )
            # The event is held to what it says and, where it carries a receipt, to that receipt and the input.
            _held_to_custody(
                _event_members(local_event),
                None,
                data_bytes,
                source=type(self._local_backend).__name__,
                payload_asked=False,
                input_file=file_path,
            )
            return local_event

        if self.runtime == "self_hosted":
            if source_uri is not None:
                raise ValidationError(
                    "Self-hosted HTTP POST /v1/analyze accepts local file bytes, not a remote source_uri.",
                    code="invalid_request",
                )
            if file is None:
                raise ValidationError("'file' (path or bytes) is required for self-hosted analysis.", code="invalid_request")
            resolved_models, _ = normalize_models(
                model=model,
                models=models,
                model_versions=model_versions,
                default_model=None if (model is None and models is None) else "pii-video",
            ) if (model is not None or models is not None) else ([], None)

            raw_bytes, resolved_name, _ = _read_local_input(file, filename=filename)
            resolved_ct = content_type or _guess_content_type(resolved_name) or "application/octet-stream"

            query_params: list[tuple[str, str]] = []
            if resolved_models:
                query_params.append(("models", ",".join(resolved_models)))
            if mode != "enforce":
                query_params.append(("mode", mode))
            qs = ("?" + urllib.parse.urlencode(query_params)) if query_params else ""

            extra_headers: dict[str, str] = {}
            sent_options: str | None = None
            if model_options:
                sent_options = _options_header(model_options)
                extra_headers["x-mf-model-options"] = sent_options
            if session_id is not None:
                extra_headers["x-mf-session-id"] = session_id

            if payload:
                request = _SentRequest(
                    tuple(resolved_models),
                    json.loads(sent_options) if sent_options is not None else None,
                    mode,
                )
                return self._analyze_in_parts(f"/v1/analyze{qs}", raw_bytes, resolved_ct, extra_headers, request)
            _, answer = self._request_json(
                "POST",
                f"/v1/analyze{qs}",
                raw_body=raw_bytes,
                authenticated=False,
                content_type=resolved_ct,
                extra_headers=extra_headers or None,
                retryable=False,
            )
            if not isinstance(answer, Mapping):
                raise MilliframeError("Self-hosted POST /v1/analyze returned an unexpected payload.")
            try:
                InferenceEvent.from_dict(answer)
            except (KeyError, TypeError, ValueError) as err:
                raise MilliframeError("Self-hosted POST /v1/analyze returned an unexpected payload.") from err
            # Its JSON answer binds the request with output json: held to what it says, its receipt, the input sent
            # and the request sent.
            sent = _SentRequest(
                tuple(resolved_models),
                json.loads(sent_options) if sent_options is not None else None,
                mode,
            )
            return _held_to_custody(
                answer,
                None,
                raw_bytes,
                source=self.base_url + "/v1/analyze",
                request=sent,
                output="json",
                payload_asked=False,
            ).event

        # Cloud runtime
        if payload:
            raise ValidationError(
                "payload=True is for a self-hosted server or the local CLI. A Cloud job hands its payload on as an output "
                'of the job: download_output(job, artifact="redacted_pdf") fetches it and checks its digest.',
                code="invalid_request",
            )
        if mode != "enforce" or session_id is not None:
            # The Cloud API takes neither (it answers 422 to both): said here, never dropped in silence.
            raise ValidationError(
                "mode and session_id are settings of a self-hosted server; the Cloud API has neither.",
                code="invalid_request",
            )
        job = self.create_job(
            source_uri=source_uri,
            file=file,
            filename=filename,
            content_type=content_type,
            model=model,
            models=models,
            media_kind=media_kind,
            model_versions=model_versions,
            model_options=model_options,
            preset=preset,
            output=output,
            chunk_sec=chunk_sec,
            output_ttl_sec=output_ttl_sec,
            webhook_url=webhook_url,
            max_duration_sec=max_duration_sec,
            sandbox=sandbox,
            idempotency_key=idempotency_key,
            accept=accept,
        )
        if wait:
            return self.wait_for_job(
                job.job_id,
                poll_interval=poll_interval,
                timeout=wait_timeout,
            )
        return job

    def _analyze_in_parts(
        self,
        path: str,
        raw_bytes: bytes,
        content_type: str,
        extra_headers: Mapping[str, str],
        request: _SentRequest,
    ) -> Analysis:
        """``POST /v1/analyze`` asking for the answer in parts: the event, and the payload a pack handed on. An answer in
        parts binds the request with ``output`` both (the event and the document), a JSON answer with ``output`` json."""
        url = self.base_url + path
        headers = self._build_headers(
            authenticated=False,
            content_type=content_type,
            accept=_PARTS_ACCEPT,
            extra=extra_headers or None,
        )
        _, answer_headers, body = self._request_raw("POST", url, body=raw_bytes, headers=headers, retryable=False)
        try:
            boundary = form_data_boundary(answer_headers.get("content-type"))
            parts = read_form_data(body, boundary) if boundary is not None else None
        except MultipartError as err:
            raise MilliframeError(f"{url} did not answer with a readable answer in parts: {err}") from err
        if parts is None:
            # In JSON: a server from before answers in parts. Its event is held to the same record, and refused where it
            # binds a payload it did not hand back.
            try:
                event_json = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as err:
                raise MilliframeError(f"{url} did not answer with valid JSON.") from err
            return _held_to_custody(event_json, None, raw_bytes, source=url, request=request, output="json")
        events = [part for part in parts if part.name == "event"]
        if len(events) != 1 or events[0].filename is not None:
            raise MilliframeError(f"{url} answered in parts without its one event part.")
        event_part = events[0]
        if (event_part.content_type or "").split(";", 1)[0].strip().lower() != "application/json":
            raise MilliframeError(f"{url} answered with an event part that is not JSON ({event_part.content_type}).")
        try:
            event_raw = json.loads(event_part.data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as err:
            raise MilliframeError(f"{url} answered with an event part that is not valid JSON.") from err
        others = [part for part in parts if part is not event_part]
        if len(others) > 1:
            raise VerificationError(
                f"{url} handed back {len(others)} payloads ({', '.join(part.name for part in others)}): a run hands on one.",
                problems=tuple(f"{part.name} is one of several payloads handed back" for part in others),
                codes=(semantics.PAYLOADS_AMBIGUOUS,),
            )
        handed = (
            _HandedBack(others[0].name, others[0].filename, others[0].content_type, others[0].data) if others else None
        )
        return _held_to_custody(event_raw, handed, raw_bytes, source=url, request=request, output="both")
