"""HTTP client for the Milliframe Cloud API and self-hosted containers, and the client of a local runtime (the
Milliframe CLI)."""

from __future__ import annotations

import dataclasses
import hmac
import json
import mimetypes
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Iterator, Literal, Mapping, Sequence, overload

from ._custody import HandedBack, SentRequest, held_to_custody, verification_error
from ._multipart import MultipartError, form_data_boundary, read_form_data
from ._unix import unix_socket_opener
from ._version import BASE_URL, LOCAL_SERVER_URL, USER_AGENT
from .errors import (
    ApiError,
    AuthenticationError,
    JobTimeoutError,
    LocalRuntimeError,
    MilliframeError,
    RateLimitError,
    ValidationError,
    VerificationError,
    api_error_from_response,
)
from . import semantics
from .local import LocalNanoBackend
from .types import (
    MAX_MEDIA_DURATION_SEC,
    Analysis,
    BatchJob,
    CustodyReceipt,
    InferenceEvent,
    Status,
    UploadTarget,
    normalize_models,
    validate_media_kind,
    validate_mode,
    validate_output,
)
from .verification import _verify_custody, canonical_json, sha256_bytes

_VALID_RUNTIMES = ("cloud", "self_hosted", "local_nano")
_RETRYABLE_STATUS_CODES = (429, 502, 503, 504)
#: Refusals that are a state, not a blip: the hosted API is not open, or the Sandbox's month is used up. Asking again in
#: a second changes nothing, so a request that could be retried is not.
_LASTING_CODES = ("not_open", "sandbox_quota_exceeded")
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


def _options_header(model_options: Mapping[str, Any]) -> str:
    """``model_options`` as the ``x-mf-model-options`` header carries them: JSON in visible ASCII, every other character
    escaped (``\\u00e9``), since a header value holds no other. A term in any script reaches the server as written.
    ``json.dumps`` writes ASCII by default and escapes every character outside space to tilde, a delete included."""
    return json.dumps(dict(model_options), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _given(**options: Any) -> list[str]:
    """The names of the options given: any value but ``None``, and a flag only when true (false asks for nothing)."""
    return [name for name, value in options.items() if value is not None and value is not False]


def _check_bounds(label: str, value: Any, low: int, high: int) -> None:
    """A whole-number request member within the bounds the API holds it to, said before anything is sent."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValidationError(f"{label} must be a whole number from {low} to {high}.", code="invalid_request")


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
    """Ask the API whether it is open: one GET request to ``/v1/status``, sent and read as :meth:`Client.status` does.

    Nothing about you or your machine is sent beyond what any HTTP request carries: no API key, whatever
    ``MILLIFRAME_API_KEY`` holds, and no retry. Raises :class:`MilliframeError` if the API cannot be reached or
    answers with anything but a status (an :class:`ApiError` for an error status).
    """
    return Client(base_url=base_url, timeout=timeout, max_retries=0).status()


#: What a local client says while it has no runtime to run files through.
_NO_LOCAL_BACKEND = (
    "runtime='local_nano' runs files through a local runtime, and none is configured: pass "
    "local_backend=SubprocessMfBackend(packs=[...]) to run them through the Milliframe CLI on this machine."
)

#: An upload goes out in pieces of this size, each under the request timeout by itself.
_UPLOAD_PIECE_BYTES = 256 * 1024


def _in_pieces(data: bytes) -> Iterator[bytes]:
    view = memoryview(data)
    for start in range(0, len(view), _UPLOAD_PIECE_BYTES):
        yield bytes(view[start : start + _UPLOAD_PIECE_BYTES])


class Client:
    """Unified Milliframe client for the Cloud API, self-hosted containers, and a local runtime (the Milliframe CLI)."""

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
        if local_backend is not None and runtime != "local_nano":
            raise ValidationError(
                "local_backend is what a local client (runtime='local_nano') runs files through; the Cloud API and a "
                "self-hosted server run them themselves.",
                code="invalid_request",
            )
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
        self._socket_open = unix_socket_opener(unix_socket) if unix_socket is not None else None
        self.runtime = runtime
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.retry_backoff_sec = float(retry_backoff_sec)
        self._extra_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self._local_backend: LocalNanoBackend | None = local_backend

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
        Milliframe CLI), or ``None``: on the Cloud API, on a self-hosted server, and on a local client given none."""
        return self._local_backend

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
                transient = api_err.code not in _LASTING_CODES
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
            raise MilliframeError(f"{url} did not answer with JSON.") from err

    def status(self) -> Status:
        """Query ``GET /v1/status`` (or local runtime readiness for ``local_nano``)."""
        if self.runtime == "local_nano":
            if self._local_backend is None:
                return Status(
                    status="unavailable",
                    message=_NO_LOCAL_BACKEND,
                    delivery_mode="local_nano",
                    raw={"status": "unavailable", "message": _NO_LOCAL_BACKEND, "delivery_mode": "local_nano"},
                )
            return self._local_backend.status()
        _, payload = self._request_json("GET", "/v1/status", authenticated=False, retryable=True)
        require_msg = self.runtime == "cloud"
        try:
            return Status.from_dict(payload, require_message=require_msg)
        except ValueError as err:
            raise MilliframeError(f"{self.base_url}/v1/status answered without a status.") from err

    def health(self) -> dict[str, Any]:
        """Query ``GET /health`` on a self-hosted server (or local runtime readiness for ``local_nano``).

        The Cloud API serves no such route: on ``runtime="cloud"`` this raises :class:`ValidationError` before anything
        is sent, and :meth:`status` says whether the Cloud API is open.
        """
        if self.runtime == "cloud":
            raise ValidationError(
                "health() asks a self-hosted server; the Cloud API has no /health. status() says whether it is open.",
                code="invalid_request",
            )
        if self.runtime == "local_nano":
            return {"status": self.status().status, "delivery_mode": "local_nano"}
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
    ) -> BatchJob:
        """Queue a Cloud batch job via ``POST /v1/analyze``.

        Accepts either ``source_uri`` (an existing ``r2://`` upload URI or presigned
        ``https://`` URL) or a local ``file`` path / raw ``bytes`` (which is uploaded
        automatically via ``POST /v1/uploads`` and direct ``PUT``).

        Nothing is charged per job: a job draws on minutes of media (video, audio) or scans (an image, a document, a 3D
        asset) that were included or bought before. It runs on the minutes and scans the plan includes this month, then
        on unit packs; with no plan, on the packs bought of its unit; with neither, or when asked (``sandbox=True``), in
        the free, watermarked Sandbox. The answer says which (``job.funding``) and what the job reserves while it runs
        (``job.reserved``): one scan, or the minutes of ``max_duration_sec``, four hours (14400 s) when none is stated,
        so state it to reserve less. A job none of them can cover is refused before it runs:
        :class:`PaymentRequiredError`, whose members say how far short it is, or :class:`RateLimitError`
        (``sandbox_quota_exceeded``) once the Sandbox's month is used up. ``output_ttl_sec`` is 3600 to 78000 s.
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
            raise verification_error(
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
        output: str | None = None,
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
        poll_interval: float | None = None,
        wait_timeout: float | None = None,
        output_dir: str | Path | None = None,
        payload: Literal[False] = False,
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
        output: str | None = None,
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
        poll_interval: float | None = None,
        wait_timeout: float | None = None,
        output_dir: str | Path | None = None,
        payload: Literal[True],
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
        output: str | None = None,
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
        poll_interval: float | None = None,
        wait_timeout: float | None = None,
        output_dir: str | Path | None = None,
        payload: bool,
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
        output: str | None = None,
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
        poll_interval: float | None = None,
        wait_timeout: float | None = None,
        output_dir: str | Path | None = None,
        payload: bool = False,
    ) -> InferenceEvent | BatchJob | Analysis:
        """Analyze a file, raw bytes, or remote URI using the configured runtime.

        - ``runtime="cloud"``: uploads local bytes via ``POST /v1/uploads`` -> ``PUT``
          (or uses ``source_uri``), submits ``POST /v1/analyze``, and returns a
          :class:`BatchJob` (polling to completion when ``wait=True``). What pays for
          it, and what it reserves while it runs, are as :meth:`create_job` says.
        - ``runtime="self_hosted"``: posts raw bytes directly to ``POST /v1/analyze``
          with query/header options matching the local container server and returns
          an :class:`InferenceEvent`.
        - ``runtime="local_nano"``: runs through the configured local backend (:class:`SubprocessMfBackend`: the
          Milliframe CLI) and returns an :class:`InferenceEvent`.

        An option the runtime would leave unread is refused with :class:`ValidationError` before anything is sent, never
        dropped:

        - A Cloud job's own options (``preset``, ``chunk_sec``, ``output_ttl_sec``, ``webhook_url``,
          ``max_duration_sec``, ``sandbox``, ``idempotency_key``, ``wait``, ``poll_interval``, ``wait_timeout``) on a
          self-hosted server or a local runtime, which analyze the file within the call and keep nothing; ``sandbox``
          and ``wait`` only when true. ``poll_interval`` and ``wait_timeout`` on the Cloud as well, without ``wait=True``.
        - ``source_uri`` off the Cloud, and a version pin (``model_versions``, ``model@version``) on a self-hosted
          server, which runs the pack it mounts (``status().models`` names its version; the CLI refuses a pin too).
        - On the Cloud API, which has none of them: a ``mode`` other than enforce, ``session_id``, ``payload=True``, and
          ``output_dir``, the folder the local CLI writes into.
        - ``output`` says what a run delivers, and its custody record binds it (``"both"`` on the Cloud by default). A
          self-hosted server, and a local runtime without ``output_dir``, deliver the event (``"json"``), and the
          payload as well under ``payload=True`` (``"both"``): another ``output`` there is refused. With ``output_dir``
          the CLI writes what ``output`` asks for (``"both"`` by default).

        ``filename``, ``content_type`` and ``media_kind`` say what the file is: the Cloud API reads them, a self-hosted
        server is sent the content type, and the local CLI reads the file itself.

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
        ``download_output(job, artifact="redacted_pdf")``.
        """
        validate_mode(mode)
        if output is not None:
            validate_output(output)
        if media_kind is not None:
            validate_media_kind(media_kind)
        if not isinstance(payload, bool):
            raise ValidationError("payload must be True or False.", code="invalid_request")

        if self.runtime == "cloud":
            if payload:
                raise ValidationError(
                    "payload=True is for a self-hosted server or the local CLI. A Cloud job hands its payload on as an "
                    'output of the job: download_output(job, artifact="redacted_pdf") fetches it and checks its digest.',
                    code="invalid_request",
                )
            if mode != "enforce" or session_id is not None:
                # The Cloud API takes neither (it answers 422 to both): said here, never dropped in silence.
                raise ValidationError(
                    "mode and session_id are settings of a self-hosted server; the Cloud API has neither.",
                    code="invalid_request",
                )
            if output_dir is not None:
                raise ValidationError(
                    "output_dir is the folder the local CLI writes a pack's outputs into; a Cloud job hands them on as "
                    "outputs of the job, fetched with download_output(job, artifact=...).",
                    code="invalid_request",
                )
            unwaited = _given(poll_interval=poll_interval, wait_timeout=wait_timeout)
            if unwaited and not wait:
                raise ValidationError(
                    f"{' and '.join(unwaited)} only {'says' if len(unwaited) == 1 else 'say'} how analyze() waits for the "
                    f"job: pass wait=True, or leave {'it' if len(unwaited) == 1 else 'them'} out.",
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
                output="both" if output is None else output,
                chunk_sec=chunk_sec,
                output_ttl_sec=output_ttl_sec,
                webhook_url=webhook_url,
                max_duration_sec=max_duration_sec,
                sandbox=sandbox,
                idempotency_key=idempotency_key,
            )
            if wait:
                return self.wait_for_job(
                    job.job_id,
                    poll_interval=1.0 if poll_interval is None else poll_interval,
                    timeout=600.0 if wait_timeout is None else wait_timeout,
                )
            return job

        # A self-hosted server and a local runtime: the file is analyzed within the call, and nothing is kept.
        here = "a self-hosted server" if self.runtime == "self_hosted" else "a local runtime"
        unread = _given(
            preset=preset,
            chunk_sec=chunk_sec,
            output_ttl_sec=output_ttl_sec,
            webhook_url=webhook_url,
            max_duration_sec=max_duration_sec,
            sandbox=sandbox,
            idempotency_key=idempotency_key,
            wait=wait,
            poll_interval=poll_interval,
            wait_timeout=wait_timeout,
        )
        if unread:
            one = len(unread) == 1
            raise ValidationError(
                f"{', '.join(unread)} {'is an option' if one else 'are options'} of a Cloud job (runtime='cloud'); {here} "
                f"analyzes the file within the call and keeps nothing, so {'it' if one else 'they'} would do nothing here.",
                code="invalid_request",
            )
        if source_uri is not None:
            raise ValidationError(
                f"source_uri names a file a Cloud job reads from storage; {here} analyzes the file or bytes you pass.",
                code="invalid_request",
            )
        if output_dir is not None and self.runtime == "self_hosted":
            raise ValidationError(
                "output_dir is the folder the local CLI writes a pack's outputs into; a self-hosted server hands the "
                "payload back in its answer: pass payload=True.",
                code="invalid_request",
            )
        if file is None:
            raise ValidationError(f"'file' (path or bytes) is required for {self.runtime} analysis.", code="invalid_request")
        delivered = "both" if payload else "json"
        if output is not None and output != delivered and output_dir is None:
            raise ValidationError(
                f"output={output!r}: {here} answers with the event (output 'json'), and with the payload a pack hands on "
                "as well under payload=True (output 'both')"
                + (", or writes what output asks for into output_dir." if self.runtime == "local_nano" else "."),
                code="invalid_request",
            )

        if self.runtime == "local_nano":
            if payload and output_dir is not None:
                raise ValidationError(
                    "payload=True hands the payload back in the answer; output_dir writes it into a folder: pass one.",
                    code="invalid_request",
                )
            backend = self._local_backend
            if backend is None:
                raise LocalRuntimeError(_NO_LOCAL_BACKEND)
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
                event_raw, handed = backend.analyze_payload(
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
                    back = HandedBack(None, handed_name, _guess_content_type(handed_name), handed_bytes)
                return held_to_custody(event_raw, back, input_bytes, source=type(backend).__name__)
            local_event = backend.analyze(
                data=data_bytes,
                file_path=file_path,
                models=resolved_models,
                model_versions=resolved_versions,
                model_options=dict(model_options) if model_options else None,
                mode=mode,
                # What the run delivers, as its record binds it: the event alone without a folder, by default the event
                # and what a pack hands on with one.
                output=("both" if output_dir is not None else "json") if output is None else output,
                output_dir=Path(output_dir) if output_dir is not None else None,
                session_id=session_id,
            )
            # The event is held to what it says and, where it carries a receipt, to that receipt and the input.
            held_to_custody(
                _event_members(local_event),
                None,
                data_bytes,
                source=type(backend).__name__,
                payload_asked=False,
                input_file=file_path,
            )
            return local_event

        # A self-hosted server runs the packs it mounts: a pin, inline or in model_versions, would select nothing.
        if model is not None or models is not None:
            resolved_models, pins = normalize_models(model=model, models=models, model_versions=model_versions)
        else:
            resolved_models, pins = [], dict(model_versions or {})
        if pins:
            raise ValidationError(
                "A version pin (model_versions, or model@version) is resolved by the Cloud API; a self-hosted server runs "
                "the pack it mounts, and status().models names its version.",
                code="invalid_request",
            )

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
        # What the server will read: the request its receipt must bind.
        request = SentRequest(tuple(resolved_models), json.loads(sent_options) if sent_options is not None else None, mode)

        if payload:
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
        # Its JSON answer binds the request with output json. It is read once, here: an answer that is no event this SDK
        # reads raises MilliframeError, and one that does not hold to what it says, its receipt, the input sent or the
        # request sent raises VerificationError.
        return held_to_custody(
            answer,
            None,
            raw_bytes,
            source=self.base_url + "/v1/analyze",
            request=request,
            output="json",
            payload_asked=False,
        ).event

    def _analyze_in_parts(
        self,
        path: str,
        raw_bytes: bytes,
        content_type: str,
        extra_headers: Mapping[str, str],
        request: SentRequest,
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
                raise MilliframeError(f"{url} did not answer with JSON.") from err
            return held_to_custody(event_json, None, raw_bytes, source=url, request=request, output="json")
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
            HandedBack(others[0].name, others[0].filename, others[0].content_type, others[0].data) if others else None
        )
        return held_to_custody(event_raw, handed, raw_bytes, source=url, request=request, output="both")
