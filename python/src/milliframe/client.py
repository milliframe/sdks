"""HTTP client for the Milliframe Cloud API and self-hosted containers, and the client of a local runtime (the
Milliframe CLI)."""

from __future__ import annotations

import contextlib
import dataclasses
import hmac
import http.client
import json
import math
import mimetypes
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence, TypeVar, overload

from . import _transfer
from ._custody import HandedBack, SentRequest, held_to_custody, verification_error
from ._multipart import MultipartError, form_data_boundary, read_form_data
from ._transfer import Body, FileInput
from ._unix import unix_socket_opener
from ._version import BASE_URL, LOCAL_SERVER_URL, USER_AGENT
from .errors import (
    ApiError,
    AuthenticationError,
    JobFailedError,
    JobTimeoutError,
    LocalRuntimeError,
    MilliframeError,
    RateLimitError,
    ValidationError,
    VerificationError,
    api_error_from_response,
)
from . import semantics
from .local import LocalNanoBackend, SubprocessMfBackend
from .types import (
    MAX_MEDIA_DURATION_SEC,
    Analysis,
    BatchJob,
    CustodyReceipt,
    InferenceEvent,
    Payload,
    Status,
    UploadTarget,
    normalize_models,
    validate_media_kind,
    validate_mode,
    validate_output,
)
from .verification import _verify_custody, canonical_json, compute_params_sha256, sha256_bytes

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

_Read = TypeVar("_Read")


def _job_failed(job: BatchJob) -> JobFailedError:
    """A job that ended without an answer, as the error it is: its error's code and word, or ``job_failed`` / ``expired``."""
    code = job.error.code if job.error is not None else ("job_failed" if job.status == "failed" else job.status)
    if job.error is not None:
        message = job.error.message
    else:
        message = "it expired before it gave an answer" if job.status == "expired" else "it gave no answer"
    return JobFailedError(
        f"Job {job.job_id} ended {job.status} ({code}): {message}",
        job_id=job.job_id,
        code=code,
        retryable=bool(job.error is not None and job.error.retryable),
        body=job.raw,
    )


def _event_lines(data: bytes, job_id: str) -> list[dict[str, Any]]:
    """The events of a job's ``events.jsonl``, each a JSON object."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        raise MilliframeError(f"Job {job_id}'s events.jsonl is not UTF-8.") from err
    events: list[dict[str, Any]] = []
    for number, line in enumerate((line for line in text.split("\n") if line.strip()), 1):
        try:
            event = json.loads(line)
        except ValueError as err:
            raise MilliframeError(f"Line {number} of job {job_id}'s events.jsonl is not JSON.") from err
        if not isinstance(event, dict):
            raise MilliframeError(f"Line {number} of job {job_id}'s events.jsonl is not an event.")
        events.append(event)
    return events


def _hold_request(receipt: CustodyReceipt, model: str, model_options: Mapping[str, Any] | None, output: str) -> None:
    """Hold a record to the request this client sent: its one pack, the options as sent, the output asked for and mode
    ``enforce``, bound as the engine binds them (doc-redact's terms by their number, never their text). Every other
    digest vouches for what ran; this one says it ran what was asked."""
    try:
        wanted = compute_params_sha256([model], model_options=model_options, output=output, mode="enforce")
    except (TypeError, ValueError, OverflowError) as err:
        raise ValidationError(f"The request has no canonical form ({err}), so no answer to it can be held to it.", code="invalid_request") from None
    if not hmac.compare_digest(wanted, receipt.params_sha256):
        raise VerificationError(
            f"The custody record binds another request than the one sent ({model}, its options, output {output}): "
            "what ran is not what was asked.",
            problems=("params_sha256 is not the hash of the request that was sent",),
            codes=(semantics.REQUEST_MISMATCH,),
        )


#: The four variables :meth:`Client.from_env` reads: exactly one of them names where files go.
_ENV_DESTINATIONS = ("MILLIFRAME_UNIX_SOCKET", "MILLIFRAME_SERVER_URL", "MILLIFRAME_CLI", "MILLIFRAME_API_KEY")
_NO_DESTINATION = (
    "Say where files go: set MILLIFRAME_UNIX_SOCKET to your own server's socket, MILLIFRAME_SERVER_URL to its "
    "address, MILLIFRAME_CLI to the Milliframe CLI on this machine, or MILLIFRAME_API_KEY for the Milliframe Cloud API."
)
#: A signed pack's file name ends so: a folder in ``MILLIFRAME_PACKS`` gives every such file in it.
_PACK_SUFFIX = ".mfpack"


def _pack_files(value: str) -> list[Path]:
    """The pack files ``MILLIFRAME_PACKS`` names: each file as given, each folder's ``.mfpack`` files by name, separated
    as ``PATH`` is. Raises :class:`ValidationError` for a name that is neither, a folder with none, or nothing at all."""
    packs: list[Path] = []
    for raw in value.split(os.pathsep):
        if not raw.strip():
            continue
        place = Path(raw.strip()).expanduser()
        if place.is_dir():
            found = sorted(path for path in place.iterdir() if path.name.endswith(_PACK_SUFFIX) and path.is_file())
            if not found:
                raise ValidationError(f"MILLIFRAME_PACKS names a folder with no {_PACK_SUFFIX} file in it ({place.name}).", code="invalid_request")
            packs.extend(found)
        elif place.is_file():
            packs.append(place)
        else:
            raise ValidationError(f"MILLIFRAME_PACKS names {place.name}, which is neither a pack file nor a folder.", code="invalid_request")
    if not packs:
        raise ValidationError("MILLIFRAME_CLI runs the packs MILLIFRAME_PACKS names: set it to the pack files, or to their folder.", code="invalid_request")
    return packs


def _text_list(value: Any, label: str) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValidationError(f"{label} must be a list of non-empty strings.", code="invalid_request")
    return list(value)


def _flag(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{label} must be True or False.", code="invalid_request")
    return value


_REGION_MEMBERS = frozenset({"page", "bbox_pt", "exemption"})


def _region(region: Any) -> dict[str, Any]:
    """A box doc-redact cuts out: ``{"page": 1, "bbox_pt": [x0, y0, x1, y1]}`` and its ``exemption`` where it has one."""
    if not isinstance(region, Mapping):
        raise ValidationError('A region is {"page": N, "bbox_pt": [x0, y0, x1, y1]}.', code="invalid_request")
    unknown = sorted(str(member) for member in region if member not in _REGION_MEMBERS)
    if unknown:
        # Nothing dropped in silence: a misspelt exemption would redact under none.
        raise ValidationError(f"A region takes page, bbox_pt and exemption, and no {', '.join(unknown)}.", code="invalid_request")
    page = region.get("page")
    box = region.get("bbox_pt")
    if not isinstance(page, int) or isinstance(page, bool) or page < 1:
        raise ValidationError("A region's page is a whole number from 1.", code="invalid_request")
    if (
        not isinstance(box, (list, tuple))
        or len(box) != 4
        or not all(isinstance(side, (int, float)) and not isinstance(side, bool) and math.isfinite(side) for side in box)
    ):
        raise ValidationError("A region's bbox_pt is four numbers: x0, y0, x1, y1 in the page's own units.", code="invalid_request")
    out: dict[str, Any] = {"page": page, "bbox_pt": [float(side) for side in box]}
    if region.get("exemption") is not None:
        out["exemption"] = region["exemption"]
    return out


def _weight_extension(given: str | None, filename: str | None) -> str | None:
    """The extension a model file is read by: the one given, or the one ``filename`` ends in, without its dot."""
    if given is not None:
        bare = given[1:] if given.startswith(".") else given
        if not isinstance(bare, str) or not bare.isascii() or not bare.isalnum() or not 1 <= len(bare) <= 16:
            raise ValidationError(f"extension {given!r} is not a file extension (1 to 16 letters and digits).", code="invalid_request")
        return bare.lower()
    tail = Path(filename).suffix[1:] if filename else ""
    return tail.lower() if tail and tail.isascii() and tail.isalnum() and len(tail) <= 16 else None


def _replaceable_pdf(path: Path) -> bool:
    """Whether a redacted PDF may take the place of the file at ``path``: a regular file named ``.pdf`` whose first
    bytes are ``%PDF-``, so that a script or a config file that only quotes one is never replaced."""
    try:
        if path.suffix.lower() != ".pdf" or not path.is_file():
            return False
        with path.open("rb") as handle:
            return handle.read(5) == b"%PDF-"
    except OSError:
        return False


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

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, *, timeout: float | None = None) -> Client:
        """A client for the one place the environment says files go, from four variables, exactly one of them set.

        - ``MILLIFRAME_UNIX_SOCKET``: your own server's socket (``mf-server --unix PATH`` in a ``--network=none``
          container, with the socket's folder mounted). Nothing leaves the machine.
        - ``MILLIFRAME_SERVER_URL``: your own server over TCP, such as ``http://127.0.0.1:8080``.
        - ``MILLIFRAME_CLI``: the Milliframe CLI (``mf``), by its path or its name on ``PATH``. It runs the packs
          ``MILLIFRAME_PACKS`` names (pack files, or folders of them, separated as ``PATH`` is) under the licence
          ``MILLIFRAME_LICENSE`` names, if they need one. Nothing leaves the machine, and no server runs.
        - ``MILLIFRAME_API_KEY``: the Milliframe Cloud API (``MILLIFRAME_BASE_URL`` points it elsewhere).

        Two of them at once, or none, is a :class:`ValidationError` that says which: each sends files to a different
        place, and none is guessed. ``environ`` defaults to ``os.environ``.
        """
        env = os.environ if environ is None else environ
        values = {name: (env.get(name) or "").strip() for name in _ENV_DESTINATIONS}
        chosen = [name for name in _ENV_DESTINATIONS if values[name]]
        if len(chosen) > 1:
            raise ValidationError(
                f"{' and '.join(chosen)} are both set. Each sends your files to a different place: keep one of them.",
                code="invalid_request",
            )
        if not chosen:
            raise ValidationError(_NO_DESTINATION, code="invalid_request")
        extra: dict[str, Any] = {} if timeout is None else {"timeout": timeout}
        if values["MILLIFRAME_CLI"]:
            license_path = (env.get("MILLIFRAME_LICENSE") or "").strip()
            backend = SubprocessMfBackend(
                packs=_pack_files(env.get("MILLIFRAME_PACKS") or ""),
                mf_bin=values["MILLIFRAME_CLI"],
                license_path=license_path or None,
                **extra,
            )
            return cls(runtime="local_nano", local_backend=backend)
        if values["MILLIFRAME_UNIX_SOCKET"]:
            return cls.from_local_server(unix_socket=values["MILLIFRAME_UNIX_SOCKET"], **extra)
        if values["MILLIFRAME_SERVER_URL"]:
            return cls.from_local_server(values["MILLIFRAME_SERVER_URL"], **extra)
        base_url = (env.get("MILLIFRAME_BASE_URL") or "").strip() or BASE_URL
        return cls(api_key=values["MILLIFRAME_API_KEY"], base_url=base_url, **extra)

    @property
    def local_backend(self) -> LocalNanoBackend | None:
        """The backend a ``runtime="local_nano"`` client runs files through (:class:`SubprocessMfBackend` for the
        Milliframe CLI), or ``None``: on the Cloud API, on a self-hosted server, and on a local client given none."""
        return self._local_backend

    def close(self) -> None:
        """End what the client keeps running between calls: the CLI processes its local backend keeps waiting
        (:meth:`SubprocessMfBackend.close`). Leaving a ``with`` block calls it. The client stays usable: a later call
        starts the CLI again. Nothing else is held open between calls."""
        backend = self._local_backend
        closing = getattr(backend, "close", None)
        if callable(closing):
            closing()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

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

    @overload
    def _request_raw(
        self,
        method: str,
        url: str,
        *,
        body: bytes | Iterable[bytes] | None = ...,
        headers: Mapping[str, str] | None = ...,
        timeout: float | None = ...,
        retryable: bool = ...,
    ) -> tuple[int, dict[str, str], bytes]: ...

    @overload
    def _request_raw(
        self,
        method: str,
        url: str,
        *,
        body: bytes | Iterable[bytes] | None = ...,
        headers: Mapping[str, str] | None = ...,
        timeout: float | None = ...,
        retryable: bool = ...,
        read: Callable[[Any], _Read],
    ) -> tuple[int, dict[str, str], _Read]: ...

    def _request_raw(
        self,
        method: str,
        url: str,
        *,
        body: bytes | Iterable[bytes] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        retryable: bool = False,
        read: Callable[[Any], Any] | None = None,
    ) -> tuple[int, dict[str, str], Any]:
        """One request, and its answer read whole, or by ``read`` (given the open answer, again for each attempt). A
        failure to reach the server or to read its answer to the end is retried where ``retryable``; what ``read``
        raises of its own is not."""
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
                    return int(response.status), resp_headers, (response.read() if read is None else read(response))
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
            except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
                # An answer cut short (IncompleteRead) is the request's failure like any other, said as such.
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
        body: Body | None = None,
        authenticated: bool = False,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        retryable: bool = False,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        url = self.base_url + path
        sent: bytes | Iterable[bytes] | None = None
        resolved_ct = content_type
        if json_body is not None:
            sent = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            resolved_ct = resolved_ct or "application/json"
        headers = self._build_headers(
            authenticated=authenticated,
            content_type=resolved_ct,
            extra=extra_headers,
        )
        if body is not None:
            # A file goes out as it is read, and its length is stated: a server takes no body of unknown length.
            sent = body.pieces()
            headers["Content-Length"] = str(body.size)
        code, _resp_headers, raw = self._request_raw(
            method,
            url,
            body=sent,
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
        file: FileInput,
        *,
        filename: str | None = None,
        content_type: str | None = None,
    ) -> UploadTarget:
        """Create a presigned upload link and ``PUT`` the file with exact signed headers.

        A file given by its path is read a piece at a time as it is sent and never held whole, so a clip of many
        gigabytes takes no more memory than a few pieces of it. Its length is the one it had when it was opened: a file
        that grows or shrinks while it is sent is refused (:class:`ValidationError`, code ``input_changed``)."""
        with _transfer.opened(file, filename) as body:
            return self._upload(body, content_type if content_type is not None else _guess_content_type(body.name))

    def _upload(self, body: Body, content_type: str | None) -> UploadTarget:
        """One body to a presigned link: the link asked for at the body's length, then the body sent a piece at a time.
        The body's :attr:`~Body.sha256` is then the digest of what was sent."""
        if body.size < 1:
            raise ValidationError("Cannot upload an empty 0-byte file.", code="invalid_request")
        target = self.create_upload(filename=body.name, size_bytes=body.size, content_type=content_type)

        # Send only the signed headers required by the presigned URL (never leak Authorization).
        put_headers: dict[str, str] = dict(target.upload_headers)
        put_headers.setdefault("Content-Length", str(body.size))
        if put_headers["Content-Length"] != str(body.size):
            raise MilliframeError(
                f"Presigned upload Content-Length ({put_headers['Content-Length']}) does not match payload size ({body.size})."
            )

        # In pieces: `timeout` is then how long one piece may stall, and never the cap of a whole upload
        # (handed over whole, a clip that takes longer than `timeout` to send could not be sent at all).
        self._request_raw(
            target.upload_method,
            target.upload_url,
            body=body.pieces(),
            headers=put_headers,
            retryable=False,
        )
        return target

    def create_job(
        self,
        *,
        source_uri: str | None = None,
        file: FileInput | None = None,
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
        automatically via ``POST /v1/uploads`` and direct ``PUT``, a file read as it is sent).

        Nothing is charged per job: a job draws on minutes of media (video, audio) or scans (an image, a document, a 3D
        asset) that were included or bought before. It runs on the minutes and scans the plan includes this month, then
        on unit packs; with no plan, on the packs bought of its unit; with neither, or when asked (``sandbox=True``), in
        the free, watermarked Sandbox. The answer says which (``job.funding``) and what the job reserves while it runs
        (``job.reserved``): one scan, or the minutes of ``max_duration_sec``, four hours (14400 s) when none is stated,
        so state it to reserve less. A job none of them can cover is refused before it runs:
        :class:`PaymentRequiredError`, whose members say how far short it is, or :class:`RateLimitError`
        (``sandbox_quota_exceeded``) once the Sandbox's month is used up. ``output_ttl_sec`` is 3600 to 78000 s.

        Name the packs to run (``model`` or ``models``): no pack is chosen for a job that names none, and a job that
        does is a :class:`ValidationError` before anything is sent.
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

        # The Cloud runs the packs a job names and no other: none is chosen for a job that names none.
        resolved_models, resolved_versions = normalize_models(model=model, models=models, model_versions=model_versions)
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

        if idempotency_key is not None and not 8 <= len(idempotency_key) <= 200:
            raise ValidationError("idempotency_key must be between 8 and 200 characters.", code="invalid_idempotency_key")

        with contextlib.ExitStack() as stack:
            upload: Body | None = None
            inferred_name = filename
            inferred_ct = content_type
            if file is not None:
                upload = stack.enter_context(_transfer.opened(file, filename))
                inferred_name = upload.name
                inferred_ct = content_type if content_type is not None else _guess_content_type(upload.name)
            elif inferred_name is None and source_uri:
                inferred_name = urllib.parse.urlsplit(source_uri).path

            # What the job is, said before anything is uploaded: a file whose kind cannot be told is not sent at all.
            resolved_kind = media_kind or _infer_media_kind(inferred_name, inferred_ct)
            if resolved_kind is None:
                raise ValidationError(
                    "Could not infer media_kind from filename or content_type; pass media_kind='video'|'audio'|'image'|'document'.",
                    code="invalid_request",
                )
            validate_media_kind(resolved_kind)
            resolved_source = self._upload(upload, inferred_ct).source_uri if upload is not None else source_uri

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
                    raise _job_failed(job)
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

        With ``destination`` the artifact is never held in memory: it is written a piece at a time, each hashed as it
        comes, into a file of its own beside ``destination``, and takes that name (replacing what was there) only once
        it is whole and its digest holds. A download that fails its digest or stops half way leaves nothing behind,
        and a file already at ``destination`` is left as it was. The path is returned.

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

        def held(actual: str, read_back: Callable[[], bytes]) -> None:
            # The digest before the bytes: nothing that fails is returned or written.
            if verify_digest and expected_sha256 is not None and not hmac.compare_digest(actual, expected_sha256):
                raise VerificationError(
                    f"Downloaded artifact {artifact!r} failed SHA-256 verification: "
                    f"expected {expected_sha256}, got {actual}.",
                    problems=(f"{artifact} is not the file the job's custody record binds",),
                    codes=(semantics.OUTPUT_MISMATCH,),
                )
            if verify_digest and certificate_of is not None:
                mismatch = _certificate_problem(read_back(), certificate_of)
                if mismatch is not None:
                    raise VerificationError(
                        f"The downloaded audit certificate is not the job's own receipt: {mismatch}",
                        problems=("audit_certificate is not the job's own custody record",),
                        codes=(semantics.OUTPUT_MISMATCH,),
                    )

        if destination is None:
            _, _, data = self._request_raw("GET", url, headers=headers, retryable=True)
            held(sha256_bytes(data) if verify_digest and expected_sha256 is not None else "", lambda: data)
            return data

        dest_path = Path(destination)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        return _transfer.downloaded(
            lambda read: self._request_raw("GET", url, headers=headers, retryable=True, read=read)[2],
            dest_path,
            # A certificate is the job's receipt, a small file: read back whole to be compared with it.
            lambda actual, written: held(actual, written.read_bytes),
        )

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

        The Cloud runs the packs a job names (``model``, ``models``) and no other, so a Cloud call that names none is
        refused. A self-hosted server and the Milliframe CLI run the packs they are given where a call names none.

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
            # The CLI, as a server, runs every pack it is given where a call names none; none is chosen for it here.
            if model is not None or models is not None:
                resolved_models, resolved_versions = normalize_models(model=model, models=models, model_versions=model_versions)
            else:
                resolved_models, resolved_versions = [], (dict(model_versions) if model_versions else None)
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
                back = None
                if handed is not None:
                    handed_name, handed_bytes = handed
                    back = HandedBack(None, handed_name, _guess_content_type(handed_name), handed_bytes)
                # A file the CLI read by its path is hashed here as it streams, never read whole.
                return held_to_custody(
                    event_raw, back, data_bytes, source=type(backend).__name__, input_file=file_path if data_bytes is None else None
                )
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

        # A file given by its path goes out as it is read, never held whole, and is held to the receipt by the digest of
        # what was sent.
        with _transfer.opened(file, filename) as body:
            resolved_ct = content_type or _guess_content_type(body.name) or "application/octet-stream"
            if payload:
                return self._analyze_in_parts(f"/v1/analyze{qs}", body, resolved_ct, extra_headers, request)
            _, answer = self._request_json(
                "POST",
                f"/v1/analyze{qs}",
                body=body,
                authenticated=False,
                content_type=resolved_ct,
                extra_headers=extra_headers or None,
                retryable=False,
            )
            sent = body.sha256
        # Its JSON answer binds the request with output json. It is read once, here: an answer that is no event this SDK
        # reads raises MilliframeError, and one that does not hold to what it says, its receipt, the input sent or the
        # request sent raises VerificationError.
        return held_to_custody(
            answer,
            None,
            None,
            input_sha256=sent,
            source=self.base_url + "/v1/analyze",
            request=request,
            output="json",
            payload_asked=False,
        ).event

    # --- the checks: one pack, one file, one answer held on every runtime ------------------------------------------

    def audit_pdf(
        self,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str | None = None,
        evidence_text: bool = False,
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """Check a PDF with doc-forensics: text a reader cannot see, instructions written for an AI, black boxes over text
        that is still there, edits made after the file was first saved.

        One call on every runtime: on the Cloud API a job is submitted and waited for and its events fetched; on your own
        server and through the CLI the event comes back at once. Every answer is held to its custody record before it is
        returned (:class:`Analysis`): its digests, the input sent, the request sent and its result. ``evidence_text``
        puts the file's own text beside its digest. ``wait_timeout`` (600 s) bounds how long a Cloud check waits, for room
        to submit its job where the account runs as many jobs as it may at once and then for the job; it and
        ``poll_interval`` are the Cloud's alone.
        """
        options = {"evidence_text": True} if _flag(evidence_text, "evidence_text") else None
        return self._run_pack(
            "doc-forensics", file, filename=filename or "document.pdf", content_type="application/pdf", options=options,
            payload=False, wait_timeout=wait_timeout, poll_interval=poll_interval, call="audit_pdf()",
        )  # fmt: skip

    def audit_office(
        self,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str | None = None,
        content_type: str | None = None,
        evidence_text: bool = False,
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """Check a Word, Excel or PowerPoint file (``.docx``, ``.xlsx``, ``.pptx``, legacy ``.doc``, ``.xls``, ``.ppt``) or
        an ``.eml`` message with office-forensics: hidden text, very hidden sheets, macros, tracked changes that still hold
        deleted text. As :meth:`audit_pdf` runs, and ``evidence_text`` likewise."""
        options = {"evidence_text": True} if _flag(evidence_text, "evidence_text") else None
        name = filename or (Path(file).name if isinstance(file, (str, os.PathLike)) else "document.bin")
        return self._run_pack(
            "office-forensics", file, filename=name, content_type=content_type or _guess_content_type(name) or "application/octet-stream",
            options=options, payload=False, wait_timeout=wait_timeout, poll_interval=poll_interval, call="audit_office()",
        )  # fmt: skip

    def redact_pdf(
        self,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str | None = None,
        rules: Sequence[str] | str | None = None,
        terms: Sequence[str] | None = None,
        regions: Iterable[Mapping[str, Any]] | None = None,
        exemption: str | None = None,
        fill: str | None = None,
        allow_undecodable_text: bool | None = None,
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """Cut text, images and shapes out of a PDF for good with doc-redact, and check the result: the event and the
        redacted PDF (``payload.data``), held to the event's custody record (the PDF's SHA-256 among it) before they are
        returned; ``payload`` is ``None`` where the pack refused the file and wrote nothing.

        ``rules`` names rules (``us_ssn``, ``email``, ...) or is ``"all"``; ``terms`` are words to cut wherever they stand
        (never written to any answer, log or record: a receipt binds their number); ``regions`` are boxes
        ``{"page": 1, "bbox_pt": [x0, y0, x1, y1]}``. With none of the three, the pack runs every rule it has.
        """
        options: dict[str, Any] = {}
        if rules is not None:
            options["rules"] = "all" if rules == "all" else _text_list(rules, 'rules (a list of rule names, or "all")')
        if terms:
            options["deny_terms"] = _text_list(terms, "terms")
        if regions:
            options["regions"] = [_region(region) for region in regions]
        if exemption is not None:
            options["exemption"] = exemption
        if fill is not None:
            if fill not in ("black", "white"):
                raise ValidationError('fill is "black" or "white".', code="invalid_request")
            options["fill"] = fill
        if allow_undecodable_text is not None:
            options["allow_undecodable_text"] = _flag(allow_undecodable_text, "allow_undecodable_text")
        return self._run_pack(
            "doc-redact", file, filename=filename or "document.pdf", content_type="application/pdf", options=options or None,
            payload=True, wait_timeout=wait_timeout, poll_interval=poll_interval, call="redact_pdf()",
        )  # fmt: skip

    def redact_pdf_to(
        self,
        file: str | Path | bytes | bytearray | memoryview,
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
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """:meth:`redact_pdf`, and the redacted PDF written to ``output_path`` once it holds.

        A file already at ``output_path`` is kept unless ``overwrite``, and ``overwrite`` replaces only a PDF (a file
        named ``.pdf`` that starts with ``%PDF-``), never the input itself; both are checked before anything is sent and
        again just before the write. A redaction is written whole or not at all: synced to disk in a file of its own
        beside ``output_path``, then given that name in one step, so a write that fails leaves nothing behind. Where the
        pack refused the file and handed nothing on, nothing is written and :class:`ApiError` says so (its ``body`` is
        the event).
        """
        target = Path(output_path).expanduser()
        if target.exists() and not overwrite:
            raise ValidationError(f"{target.name} already exists: choose another path or pass overwrite=True.", code="invalid_request")
        if target.exists() and not _replaceable_pdf(target):
            raise ValidationError(f"{target.name} is not a PDF (a file named .pdf that starts with %PDF-): a redacted file replaces only a PDF.", code="invalid_request")
        if not target.parent.is_dir():
            raise ValidationError(f"The folder for {target.name} does not exist.", code="invalid_request")
        if not isinstance(file, (bytes, bytearray, memoryview)) and Path(file).expanduser().resolve() == target.resolve():
            raise ValidationError("The output path is the input itself: write the redacted PDF to a new file.", code="invalid_request")
        analysis = self.redact_pdf(
            file, filename=filename, rules=rules, terms=terms, regions=regions, exemption=exemption, fill=fill,
            allow_undecodable_text=allow_undecodable_text, wait_timeout=wait_timeout, poll_interval=poll_interval,
        )  # fmt: skip
        if analysis.payload is None:
            details = analysis.event.models.get("doc-redact") or {}
            state = details.get("state") if isinstance(details.get("state"), str) else analysis.event.fused_verdict
            raise ApiError(f"doc-redact refused the file ({state}): nothing was written to {target.name}.", code=str(state), body=analysis.event.raw)
        if target.exists() and (not overwrite or not _replaceable_pdf(target)):  # it may have changed while the check ran
            raise ValidationError(f"{target.name} changed while the check ran and is not a PDF to replace: nothing was written over it.", code="invalid_request")
        _transfer.written_whole(target, analysis.payload.data, overwrite=overwrite)
        return analysis

    def sanitize_payload(
        self,
        payload: str | bytes | bytearray | memoryview,
        *,
        as_text: bool = False,
        image_hosts: Sequence[str] | None = None,
        plain: bool | None = None,
        tool_pin: Mapping[str, Any] | None = None,
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """Take out of an agent's payload what a model reads and a person does not see, with agent-payload-cdr: the event
        and the payload to hand on in its place (``payload.data``), held to the event's custody record. ``payload`` is
        ``None`` where the input passes as it came (verdict ``ok``) or nothing may pass (``block``): the event says which.

        ``payload`` is an MCP JSON-RPC message, any JSON, or text (a tool result, a fetched page); ``as_text`` reads it as
        text whatever it begins with. ``image_hosts`` are hosts whose images may stay (``*.example.org`` for a whole
        domain); ``plain`` says the text is not Markdown or HTML; ``tool_pin`` holds a ``tools/list`` result to a pin made
        earlier.
        """
        if isinstance(payload, str):
            data = payload.encode("utf-8")
        elif isinstance(payload, (bytes, bytearray, memoryview)):
            data = bytes(payload)
        else:
            raise ValidationError("payload must be text or bytes.", code="invalid_request")
        reads_as_text = _flag(as_text, "as_text")
        options: dict[str, Any] = {"input": "text" if reads_as_text else "payload"}
        if image_hosts is not None:
            options["image_hosts"] = _text_list(image_hosts, "image_hosts")
        if plain is not None:
            options["plain"] = _flag(plain, "plain")
        if tool_pin is not None:
            if not isinstance(tool_pin, Mapping):
                raise ValidationError("tool_pin must be the pin object an earlier tools/list was pinned to.", code="invalid_request")
            options["tool_pin"] = dict(tool_pin)
        as_json = not reads_as_text and data.lstrip()[:1] in (b"{", b"[")
        return self._run_pack(
            "agent-payload-cdr", data, filename="payload.json" if as_json else "payload.txt",
            content_type="application/json" if as_json else "text/plain; charset=utf-8", options=options, payload=True,
            wait_timeout=wait_timeout, poll_interval=poll_interval, call="sanitize_payload()",
        )  # fmt: skip

    def audit_weights(
        self,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str | None = None,
        extension: str | None = None,
        allowed_globals: Sequence[Sequence[str]] | None = None,
        trusted_domains: Sequence[str] | None = None,
        wait_timeout: float | None = None,
        poll_interval: float | None = None,
    ) -> Analysis:
        """Judge a model file (``.safetensors``, ``.gguf``, ``.onnx``, a pickle or a PyTorch archive) with
        agent-payload-cdr's weight gate: what in it runs code when it is loaded, and whether it can be read whole. The
        event's verdict is ``block`` (``recommended_action`` ``quarantine_artifact``) for a file that must not be loaded,
        and the event is held to its custody record like every check's. Through the CLI a file given by its path is
        read by the CLI alone, and hashed here as it streams; ``extension`` (taken from the name where not given) says
        how to read a file with no magic number, such as a pickle.
        """
        name = filename or (Path(file).name if isinstance(file, (str, os.PathLike)) else "model.bin")
        options: dict[str, Any] = {"input": "artifact"}
        read_as = _weight_extension(extension, name)
        if read_as is not None:
            options["extension"] = read_as
        if allowed_globals is not None:
            if isinstance(allowed_globals, (str, bytes)) or not all(
                isinstance(pair, (list, tuple)) and len(pair) == 2 and all(isinstance(part, str) and part for part in pair) for pair in allowed_globals
            ):
                raise ValidationError("allowed_globals must be a list of [module, name] pairs.", code="invalid_request")
            options["allowed_globals"] = [list(pair) for pair in allowed_globals]
        if trusted_domains is not None:
            options["trusted_domains"] = _text_list(trusted_domains, "trusted_domains")
        return self._run_pack(
            "agent-payload-cdr", file, filename=name, content_type="application/octet-stream", options=options, payload=False,
            wait_timeout=wait_timeout, poll_interval=poll_interval, call="audit_weights()",
        )  # fmt: skip

    def read_events(self, job: BatchJob) -> list[InferenceEvent]:
        """The events a Cloud job wrote (its ``events.jsonl``). The job's receipt is verified before anything is fetched,
        the file is held to its digest once it is, and each event to what it says; where the receipt binds an event's
        result (a document job writes one event), that event is held to it too."""
        if self.runtime != "cloud":
            raise ValidationError(
                "read_events() reads a Cloud job's events; a self-hosted server and the CLI answer with the event itself.",
                code="invalid_request",
            )
        raw = self.download_output(job, artifact="events_jsonl")
        if not isinstance(raw, bytes):  # pragma: no cover - download_output returns bytes without a destination
            raise MilliframeError("The job's events.jsonl did not come back as bytes.")
        events = _event_lines(raw, job.job_id)
        for event in events:
            said = list(semantics.semantic_problems(event))
            if said:
                raise verification_error(f"An event of job {job.job_id} contradicts itself.", said)
        outputs = job.custody.outputs_sha256 if job.custody is not None else None
        if outputs and "result" in outputs:
            if len(events) != 1:
                raise VerificationError(
                    f"Job {job.job_id}'s receipt binds one event's result, and its events.jsonl holds {len(events)}.",
                    problems=(f"events.jsonl holds {len(events)} events, and the receipt binds the result of one",),
                    codes=(semantics.RESULT_UNBOUND,),
                )
            _, found = _verify_custody(job, event=events[0])
            problems = [problem for problem in found if problem.code != semantics.INPUT_AS_OUTPUT]
            if problems:
                raise verification_error(f"Job {job.job_id}'s event does not hold to its receipt.", problems)
        try:
            return [InferenceEvent.from_dict(event) for event in events]
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError(f"An event of job {job.job_id} is not one this SDK can read.") from err

    def _run_pack(
        self,
        model: str,
        file: str | Path | bytes | bytearray | memoryview,
        *,
        filename: str,
        content_type: str,
        options: Mapping[str, Any] | None,
        payload: bool,
        wait_timeout: float | None,
        poll_interval: float | None,
        call: str,
    ) -> Analysis:
        """One pack over one file, on whichever runtime this client is, and its answer held before it is returned. On a
        self-hosted server and through the CLI, :meth:`analyze` holds what it sends and what comes back, and the CLI's
        record is held to the request it was given here (it states its options nowhere else); an answer that carries no
        custody record vouches for nothing and is refused. On the Cloud API, the job's (:meth:`_run_pack_job`)."""
        if _transfer.size_of(file) < 1:
            raise ValidationError(f"{call} was given an empty file: there is nothing to check.", code="invalid_request")
        model_options = {model: dict(options)} if options else None
        if self.runtime == "cloud":
            # How the job is waited for is said before anything is uploaded or submitted.
            for label, value in (("wait_timeout", wait_timeout), ("poll_interval", poll_interval)):
                if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0):
                    raise ValidationError(f"{label} must be a number of seconds above 0.", code="invalid_request")
            return self._run_pack_job(model, file, filename, content_type, model_options, payload, wait_timeout, poll_interval)
        here = "a self-hosted server" if self.runtime == "self_hosted" else "the Milliframe CLI"
        unwaited = _given(wait_timeout=wait_timeout, poll_interval=poll_interval)
        if unwaited:
            raise ValidationError(f"{' and '.join(unwaited)} say how a Cloud job is waited for; {here} answers within the call.", code="invalid_request")
        if payload:
            analysis = self.analyze(file, filename=filename, content_type=content_type, model=model, model_options=model_options, payload=True)
        else:
            event = self.analyze(file, filename=filename, content_type=content_type, model=model, model_options=model_options)
            analysis = Analysis(event=event)  # type: ignore[arg-type]
        if analysis.event.custody is None:
            raise VerificationError(
                f"The answer to {call} carries no custody record, so nothing vouches for it.",
                problems=("the answer has no custody record",),
                codes=(semantics.RECEIPT_MISSING,),
            )
        if self.runtime == "local_nano":
            _hold_request(analysis.event.custody, model, model_options, "both" if payload else "json")
        return analysis

    def _run_pack_job(
        self,
        model: str,
        file: str | Path | bytes | bytearray | memoryview,
        filename: str,
        content_type: str,
        model_options: Mapping[str, Any] | None,
        payload: bool,
        wait_timeout: float | None,
        poll_interval: float | None,
    ) -> Analysis:
        """A check on the Cloud API: the file uploaded once, the job submitted with a key of its own (a retry of the
        submission cannot run it twice) and waited for; then its events and the file it hands on fetched, and held. Where
        the account runs as many jobs as it may (``concurrency_limit``), the submission waits for room: ``wait_timeout``
        bounds the wait for room and for the job together.
        :meth:`download_output` holds the job's receipt before it fetches anything, and each file to its digest; then the
        one event to the receipt beside the input sent, and the receipt to the request this client sent, which the job's
        own statement of it could differ from."""
        output = "both" if payload else "json"
        deadline = time.monotonic() + (600.0 if wait_timeout is None else float(wait_timeout))
        # Uploaded once, a file read as it is sent; the receipt is held to the digest of what was sent.
        with _transfer.opened(file, filename) as body:
            upload = self._upload(body, content_type)
            name, sent = body.name, body.sha256
        key = f"milliframe-{uuid.uuid4().hex}"
        pause = 1.0 if poll_interval is None else float(poll_interval)
        while True:
            try:
                job = self.create_job(
                    source_uri=upload.source_uri, filename=name, content_type=content_type, model=model, media_kind="document",
                    model_options=model_options, output=output, idempotency_key=key,
                )  # fmt: skip
                break
            except RateLimitError as err:
                # The account runs as many jobs as it may at once. A refused submission leaves nothing behind (no job, no
                # reservation), so it goes again under the same key once one may have ended, until the check's time is up.
                left = deadline - time.monotonic()
                if err.code != "concurrency_limit" or left <= 0:
                    raise
                time.sleep(min(err.retry_after if err.retry_after is not None else pause, left, 30.0))
                pause = min(pause * 1.5, 10.0)
        if not job.is_terminal:
            job = self.wait_for_job(
                job.job_id,
                poll_interval=1.0 if poll_interval is None else poll_interval,
                timeout=max(deadline - time.monotonic(), 0.001),
            )
        if job.status != "completed":
            raise _job_failed(job)
        if job.custody is None:
            raise VerificationError(
                f"Job {job.job_id} carries no custody receipt, so nothing vouches for its answer.",
                problems=("the job has no custody record",),
                codes=(semantics.RECEIPT_MISSING,),
            )
        events_raw = self.download_output(job, artifact="events_jsonl")
        events = _event_lines(events_raw if isinstance(events_raw, bytes) else b"", job.job_id)
        if len(events) != 1:
            raise MilliframeError(f"A document job answers with one event; job {job.job_id}'s events.jsonl holds {len(events)}.")
        verification, problems = _verify_custody(job, input_sha256=sent, event=events[0])
        if problems:
            raise verification_error(f"Job {job.job_id}'s answer does not hold to its receipt.", problems)
        if not verification.checked_files.get("result"):
            raise VerificationError(
                f"Job {job.job_id}'s receipt binds no result, so nothing vouches for its answer.",
                problems=("custody.outputs_sha256.result is missing",),
                codes=(semantics.RESULT_UNBOUND,),
            )
        _hold_request(job.custody, model, model_options, output)
        try:
            event = InferenceEvent.from_dict(events[0])
        except (KeyError, TypeError, ValueError) as err:
            raise MilliframeError(f"Job {job.job_id}'s event is not one this SDK can read.") from err
        return Analysis(event=event, payload=self._job_payload(job, events[0]) if payload else None, job=job)

    def _job_payload(self, job: BatchJob, event: Mapping[str, Any]) -> Payload | None:
        """The one payload a held job hands on, fetched from the link the job states and held to the digest its receipt
        binds; ``None`` where the receipt binds none. A receipt that binds one the job states no link for is refused: its
        file cannot be had, and nothing stands in for it."""
        outputs = (job.custody.outputs_sha256 if job.custody is not None else None) or {}
        bound = sorted(name for name in outputs if name not in ("result", "events_jsonl", "output_media"))
        if not bound:
            return None
        if len(bound) > 1:
            raise VerificationError(
                f"Job {job.job_id} binds {len(bound)} payloads ({', '.join(bound)}): a check hands on one.",
                problems=tuple(f"outputs_sha256.{name} is one of several payloads bound" for name in bound),
                codes=(semantics.PAYLOADS_AMBIGUOUS,),
            )
        name = bound[0]
        artifacts = job.artifacts
        url = ((artifacts.structured_urls or {}).get(name) or (artifacts.output_media_urls or {}).get(name)) if artifacts else None
        if not url:
            raise VerificationError(
                f"Job {job.job_id} binds a payload ({name}) and states no link to it: an API from before payloads were "
                "handed on. Nothing stands in for it.",
                problems=(f"outputs_sha256.{name} is bound and was not handed back",),
                codes=(semantics.PAYLOAD_MISSING,),
            )
        data = self.download_output(url, verify_digest=False)
        if not isinstance(data, bytes) or not hmac.compare_digest(sha256_bytes(data), outputs[name]):
            raise VerificationError(
                f"The {name} job {job.job_id} handed on is not the file its receipt binds.",
                problems=(f"{name} is not the file the job's custody record binds",),
                codes=(semantics.OUTPUT_MISMATCH,),
            )
        model = (event.get("models") or {}).get("agent-payload-cdr") if isinstance(event.get("models"), Mapping) else None
        if name == "redacted_pdf":
            content_type, filename = "application/pdf", "redacted.pdf"
        else:
            reads_text = isinstance(model, Mapping) and model.get("payload") == "text"
            content_type = "text/plain; charset=utf-8" if reads_text else "application/json"
            filename = "sanitized" if name == "sanitized_payload" else None
        return Payload(name=name, filename=filename, content_type=content_type, sha256=outputs[name], data=data)

    def _analyze_in_parts(
        self,
        path: str,
        sent: Body,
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
        headers["Content-Length"] = str(sent.size)
        _, answer_headers, body = self._request_raw("POST", url, body=sent.pieces(), headers=headers, retryable=False)
        input_sha256 = sent.sha256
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
            return held_to_custody(event_json, None, None, input_sha256=input_sha256, source=url, request=request, output="json")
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
        return held_to_custody(event_raw, handed, None, input_sha256=input_sha256, source=url, request=request, output="both")
