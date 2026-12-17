"""Files sent and received in pieces, each piece hashed as it goes.

A file given by its path goes out as it is read, a piece at a time, and is never held whole: its SHA-256 is taken from
the very pieces sent, so what a custody receipt is held to is what was sent. A file received is written beside the name
it is for and takes that name only once it is whole and its SHA-256 holds: a download that fails its digest, or stops
half way, leaves nothing behind, and a file already there is left as it was.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import IO, Any, Callable, Iterator, Union

from .errors import MilliframeError, ValidationError

#: A file goes out, and comes in, in pieces of this size: each under the request timeout by itself, and never more than
#: a few held at once.
PIECE_BYTES = 256 * 1024

#: A file to send: its bytes, or the path of a file read as it is sent.
FileInput = Union[str, "os.PathLike[str]", bytes, bytearray, memoryview]


class Body:
    """What a request sends: bytes held in memory, or a file read a piece at a time as it is sent.

    Its length is fixed before anything is sent (the ``Content-Length`` a presigned upload is signed for), and its SHA-256
    is taken from the pieces as they go out: :attr:`sha256` is the digest of what was sent, once all of it was. A file
    that grows or shrinks while it is sent is refused, rather than sent as a file it is not.
    """

    def __init__(self, name: str, size: int, *, data: bytes | None = None, handle: IO[bytes] | None = None) -> None:
        self.name = name
        self.size = size
        self._data = data
        self._handle = handle
        self._hash = hashlib.sha256()
        self._sent = 0
        self._started = False
        self._whole = False

    @property
    def held(self) -> bytes | None:
        """The bytes where they are held in memory; ``None`` for a file read as it is sent."""
        return self._data

    def pieces(self) -> Iterator[bytes]:
        """The body a piece at a time, each hashed as it goes. A body is sent once."""
        if self._started:
            raise MilliframeError(f"{self.name} was sent already: a body is read once.")
        self._started = True
        if self._data is not None:
            view = memoryview(self._data)
            for start in range(0, len(view), PIECE_BYTES):
                yield self._count(bytes(view[start : start + PIECE_BYTES]))
            self._whole = True
            return
        assert self._handle is not None
        while self._sent < self.size:
            piece = self._read(min(PIECE_BYTES, self.size - self._sent))
            if not piece:
                raise ValidationError(
                    f"{self.name} ended after {self._sent} of its {self.size} bytes while it was sent: it changed, and "
                    "nothing it became was sent whole.",
                    code="input_changed",
                )
            yield self._count(piece)
        if self._read(1):
            raise ValidationError(
                f"{self.name} grew past its {self.size} bytes while it was sent: it changed, and only what it was is sent.",
                code="input_changed",
            )
        self._whole = True

    def _read(self, size: int) -> bytes:
        assert self._handle is not None
        try:
            return self._handle.read(size)
        except OSError as err:
            # Said as the file's, never as the network's: nothing would come of asking the server again.
            raise MilliframeError(f"{self.name} could not be read: {err}") from err

    def _count(self, piece: bytes) -> bytes:
        self._hash.update(piece)
        self._sent += len(piece)
        return piece

    @property
    def sha256(self) -> str:
        """``sha256:<64 hex>`` of what was sent: the bytes held, or a file once it was sent whole and unchanged."""
        if self._whole:
            return "sha256:" + self._hash.hexdigest()
        if self._data is not None:
            return "sha256:" + hashlib.sha256(self._data).hexdigest()
        raise MilliframeError(f"{self.name} was not sent whole, so nothing it was can be held to a receipt.")


@contextlib.contextmanager
def opened(file: FileInput, filename: str | None = None, *, default_name: str = "input.bin") -> Iterator[Body]:
    """A :class:`Body` for ``file``: bytes as they are, or the file a path names, opened once, its length taken from what
    was opened. A path that names no regular file is a :class:`ValidationError`, said before anything is sent."""
    if isinstance(file, (bytes, bytearray, memoryview)):
        data = bytes(file)
        yield Body(filename or default_name, len(data), data=data)
        return
    path = Path(file)
    # Asked before it is opened: opening a named pipe would wait for a writer that may never come.
    if not path.is_file():
        raise ValidationError(f"Input file does not exist: {path}", code="invalid_request")
    try:
        handle = path.open("rb")
    except OSError as err:
        raise ValidationError(f"Input file cannot be read: {path} ({err.strerror or err})", code="invalid_request") from err
    with handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError(f"Input file does not exist: {path}", code="invalid_request")
        yield Body(filename or path.name, info.st_size, handle=handle)


def size_of(file: FileInput) -> int:
    """How many bytes ``file`` holds: bytes as they are, or the file a path names (a :class:`ValidationError` where none)."""
    if isinstance(file, (bytes, bytearray, memoryview)):
        return len(file)
    path = Path(file)
    if not path.is_file():
        raise ValidationError(f"Input file does not exist: {path}", code="invalid_request")
    return path.stat().st_size


def temporary_beside(target: Path) -> Path:
    """A new empty file in ``target``'s folder, under a hidden name of its own, made as any new file is (the umask
    applies): where a file for ``target`` is written before it takes that name."""
    for _ in range(16):
        candidate = target.with_name(f".{target.name[:96]}.{uuid.uuid4().hex[:16]}.part")
        try:
            descriptor = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        except FileExistsError:
            continue
        os.close(descriptor)
        return candidate
    raise MilliframeError(f"No temporary name beside {target.name} was free.")  # pragma: no cover - 16 random names taken


def receive(response: Any, temporary: Path) -> str:
    """Read an answer's body to its end into ``temporary``, a piece at a time, each hashed as it is written, and the file
    synced to disk: its ``sha256:<64 hex>``. A body read again (a retried download) starts the file over. A body that
    ends before the length it states is the request's failure (``IncompleteRead``), and may be asked for again; a
    failure to write is said as the file's (:class:`MilliframeError`), never as the network's."""
    hasher = hashlib.sha256()
    count = 0
    try:
        out = temporary.open("wb")
    except OSError as err:
        raise MilliframeError(f"{temporary.name} could not be written: {err}") from err
    with out:
        while True:
            piece = response.read(PIECE_BYTES)  # a network failure here is the request's own: it may be asked again
            if not piece:
                break
            hasher.update(piece)
            count += len(piece)
            try:
                out.write(piece)
            except OSError as err:
                raise MilliframeError(f"{temporary.name} could not be written: {err}") from err
        # A sized read ends quietly where the connection does (http.client keeps that for compatibility): the length
        # the answer stated says whether all of it came.
        stated = (getattr(response, "headers", None) or {}).get("Content-Length")
        if isinstance(stated, str) and stated.strip().isdigit() and int(stated) != count:
            raise http.client.IncompleteRead(b"", max(int(stated) - count, 0))
        try:
            out.flush()
            os.fsync(out.fileno())
        except OSError as err:
            raise MilliframeError(f"{temporary.name} could not be written: {err}") from err
    return "sha256:" + hasher.hexdigest()


def place(temporary: Path, target: Path, *, overwrite: bool) -> None:
    """Give a whole, synced file its name in one step: with ``overwrite`` in place of what is there, else only where
    nothing is (a :class:`ValidationError` where something is, and it is left as it was)."""
    if overwrite:
        os.replace(temporary, target)
        return
    try:
        os.link(temporary, target)  # made only where no file is, in one step
        return
    except FileExistsError:
        raise ValidationError(f"{target.name} already exists: choose another path or pass overwrite=True.", code="invalid_request") from None
    except OSError:
        pass  # a filesystem without hard links: the name is made only where none is, and filled whole or taken away
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except FileExistsError:
        raise ValidationError(f"{target.name} already exists: choose another path or pass overwrite=True.", code="invalid_request") from None
    try:
        with os.fdopen(descriptor, "wb") as out, temporary.open("rb") as source:
            shutil.copyfileobj(source, out, PIECE_BYTES)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def written_whole(target: Path, data: bytes, *, overwrite: bool) -> None:
    """``data`` written to ``target`` whole or not at all: synced in a file beside it, then given its name in one step."""
    temporary = temporary_beside(target)
    try:
        with temporary.open("wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        place(temporary, target, overwrite=overwrite)
    finally:
        temporary.unlink(missing_ok=True)


def downloaded(fetch: Callable[[Callable[[Any], str]], str], target: Path, check: Callable[[str, Path], None]) -> Path:
    """A download written to ``target`` once it holds. ``fetch`` sends the request and hands the answer to the reader it
    is given (again for each attempt); ``check`` raises where the file's digest, or the file itself, does not hold. Until
    both have passed the file has a name of its own beside ``target``, and on any failure it is taken away: ``target``
    is never a file that failed its digest, nor one cut short, and a file already there is left as it was."""
    temporary = temporary_beside(target)
    try:
        digest = fetch(lambda response: receive(response, temporary))
        check(digest, temporary)
        os.replace(temporary, target)
        return target
    finally:
        temporary.unlink(missing_ok=True)
