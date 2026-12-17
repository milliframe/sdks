"""A transfer may take longer than a request may wait for its answer, a file goes out and comes in a piece at a time,
and a Cloud call drops no setting in silence.

Loopback only: the storage stand-ins below read an upload slowly on purpose, or hand a download over whole, cut short,
or wrong.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

from milliframe import BatchJob, Client, MilliframeError, ValidationError, VerificationError, compute_custody_digest, compute_params_sha256, sha256_bytes
from milliframe import _transfer

BODY_BYTES = 12 * 1024 * 1024
#: The stand-in takes 512 KiB every 0.1 s: about 2.4 s for the body, three times the client's 0.8 s.
READ_BYTES, READ_EVERY_S, CLIENT_TIMEOUT_S = 512 * 1024, 0.1, 0.8


class SlowStorage:
    """One PUT, read at a steady slow pace into a small buffer, then answered 200."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.received = 0
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        connection, _ = self.listener.accept()
        with connection:
            head = b""
            while b"\r\n\r\n" not in head:
                head += connection.recv(4096)
            head, _, rest = head.partition(b"\r\n\r\n")
            length = int([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")][0])
            self.received = len(rest)
            while self.received < length:
                time.sleep(READ_EVERY_S)
                self.received += len(connection.recv(READ_BYTES))
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=5)


class Api:
    """POST /v1/uploads answers with a link to the slow storage; nothing else is asked of it."""

    def __init__(self, storage_url: str) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.storage_url, self.asked = storage_url, []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += connection.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")] or [b"0"])[0])
                while len(body) < length:
                    body += connection.recv(65536)
                self.asked.append(head.split(b"\r\n")[0].decode())
                sent = json.loads(body) if body else {}
                answer = json.dumps({
                    "upload_id": "upl_01SLOWUPLOAD1", "upload_url": f"{self.storage_url}/bucket/clip.mp4?sig=abc", "upload_method": "PUT",
                    "upload_headers": {"Content-Length": str(sent.get("size_bytes", 0)), "Content-Type": "video/mp4"},
                    "upload_expires_in_sec": 900, "source_uri": "r2://scratch/org/uploads/clip.mp4",
                }).encode()  # fmt: skip
                connection.sendall(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(answer)).encode() + b"\r\n\r\n" + answer)

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=5)


class TransferTest(unittest.TestCase):
    def test_an_upload_that_outlasts_the_request_timeout_still_arrives_whole(self) -> None:
        storage = SlowStorage()
        api = Api(storage.url)
        try:
            client = Client(api_key="test-key", base_url=api.url, timeout=CLIENT_TIMEOUT_S, max_retries=0)
            started = time.monotonic()
            target = client.upload_file(bytes(BODY_BYTES), filename="clip.mp4", content_type="video/mp4")
            took = time.monotonic() - started
        finally:
            api.close()
            storage.close()
        self.assertEqual(target.source_uri, "r2://scratch/org/uploads/clip.mp4")
        self.assertEqual(storage.received, BODY_BYTES)
        self.assertGreater(took, CLIENT_TIMEOUT_S, "the upload did take longer than one request may wait")

    def test_the_cloud_refuses_a_self_hosted_setting_before_anything_is_sent(self) -> None:
        api = Api("http://127.0.0.1:9")
        try:
            client = Client(api_key="test-key", base_url=api.url, max_retries=0)
            for setting in ({"mode": "shadow"}, {"session_id": "s-1"}):
                with self.assertRaises(ValidationError) as raised:
                    client.analyze(file=b"0123", filename="clip.mp4", model="pii-video", **setting)
                self.assertIn("self-hosted", str(raised.exception))
        finally:
            api.close()
        self.assertEqual(api.asked, [], "no upload was made for a call that was refused")


#: A file of this size is sent and received here while the memory the client takes is measured: whole, it would take all
#: of it; a piece at a time, a few pieces.
LARGE_BYTES = 24 * 1024 * 1024
#: The most a transfer of ``LARGE_BYTES`` may take at once: well above a few 256 KiB pieces, well below the file.
HELD_AT_MOST = 4 * 1024 * 1024


def large_file(folder: str, name: str = "clip.mp4") -> tuple[Path, str]:
    """A file of ``LARGE_BYTES`` that no two pieces of repeat, and its digest."""
    path = Path(folder) / name
    hasher = hashlib.sha256()
    with path.open("wb") as out:
        for index in range(LARGE_BYTES // (1024 * 1024)):
            block = hashlib.sha256(str(index).encode()).digest() * (1024 * 1024 // 32)
            hasher.update(block)
            out.write(block)
    return path, "sha256:" + hasher.hexdigest()


def most_held(run: Callable[[], Any]) -> tuple[Any, int]:
    """What ``run`` returns, and the most memory (traced Python allocations) taken at once while it ran."""
    tracemalloc.start()
    try:
        result = run()
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class _Storage:
    """A loopback store, one request at a time: a PUT read to its end and hashed as it comes (never kept), a GET answered
    with ``serve(attempt)``, as ``(bytes stated, body)``: a body shorter than it states is cut short."""

    def __init__(self, serve: Callable[[int], tuple[int, bytes]] | None = None, on_first_piece: Callable[[], None] | None = None) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.serve, self.on_first_piece = serve, on_first_piece
        self.received: list[tuple[int, str]] = []
        self.gets = 0
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                try:
                    self.answer(connection)
                except OSError:
                    pass  # the client went away: what it sent is what was counted

    def answer(self, connection: socket.socket) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            data = connection.recv(65536)
            if not data:
                return
            head += data
        head, _, rest = head.partition(b"\r\n\r\n")
        method = head.split(b" ", 1)[0]
        if method == b"GET":
            self.gets += 1
            stated, body = self.serve(self.gets) if self.serve else (0, b"")
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: " + str(stated).encode() + b"\r\n\r\n")
            connection.sendall(body)
            return
        length = int([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")][0])
        hasher, count = hashlib.sha256(rest), len(rest)
        if self.on_first_piece is not None:
            self.on_first_piece()
        while count < length:
            data = connection.recv(65536)
            if not data:
                break
            hasher.update(data)
            count += len(data)
        self.received.append((count, "sha256:" + hasher.hexdigest()))
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=5)


def job_binding(digest: str, url: str) -> BatchJob:
    """A completed Cloud job whose receipt holds and binds its media output to ``digest``, at ``url``."""
    custody: dict[str, Any] = {
        "input_sha256": sha256_bytes(b"the clip that was sent"),
        "output_sha256": digest,
        "outputs_sha256": {"events_jsonl": sha256_bytes(b'{"event":1}\n'), "output_media": digest},
        "bundle_sha256s": {"pii-video": "sha256:" + "a" * 64},
        "pipeline_sha256s": {"pii-video": "sha256:" + "b" * 64},
        "params_sha256": compute_params_sha256(["pii-video"], model_options=None, output="both", mode="enforce"),
        "signer_kind": "milliframe_cloud_sig",
        "signing_key_id": "rcpt-key-test-0001",
        "signature": "A" * 86 + "==",
        "signed_at_utc": "2026-12-01T00:00:01Z",
    }
    custody["digest_sha256"] = compute_custody_digest(custody)
    return BatchJob.from_dict({
        "schema_version": "1.0.0", "job_id": "job_0000000000000001", "status": "completed", "delivery_mode": "cloud_batch",
        "source_uri": "r2://scratch/org/clip.mp4", "media_kind": "video", "models": ["pii-video"], "model_options": None,
        "output": "both", "chunk_sec": None, "output_ttl_sec": 3600, "created_at_utc": "2026-12-01T00:00:00Z",
        "completed_at_utc": "2026-12-01T00:00:01Z", "artifacts": {"output_media_url": url, "events_jsonl_url": f"{url}.events"},
        "custody": custody,
    })  # fmt: skip


def leftovers(folder: str) -> list[str]:
    return sorted(name for name in os.listdir(folder) if name.endswith(".part"))


class StreamingTest(unittest.TestCase):
    def test_a_file_given_by_its_path_is_uploaded_a_piece_at_a_time(self) -> None:
        storage = _Storage()
        api = Api(storage.url)
        self.addCleanup(api.close)
        self.addCleanup(storage.close)
        with tempfile.TemporaryDirectory() as folder:
            path, digest = large_file(folder)
            client = Client(api_key="test-key", base_url=api.url, max_retries=0)
            target, held = most_held(lambda: client.upload_file(path))
        self.assertEqual(target.source_uri, "r2://scratch/org/uploads/clip.mp4")
        self.assertEqual(storage.received, [(LARGE_BYTES, digest)])
        self.assertLess(held, HELD_AT_MOST, f"{held} bytes held at once to send {LARGE_BYTES}")

    def test_a_file_that_changes_while_it_is_sent_is_refused_as_the_file_it_is(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path, _ = large_file(folder)
            def grow(file: Path) -> None:
                with file.open("ab") as out:
                    out.write(b"more")

            for name, change in (("shrinks", lambda: os.truncate(path, 1024)), ("grows", lambda: grow(path))):
                with self.subTest(name), _transfer.opened(path) as body:
                    pieces = body.pieces()
                    next(pieces)
                    change()
                    with self.assertRaises(ValidationError) as caught:
                        for _ in pieces:
                            pass
                    self.assertEqual(caught.exception.code, "input_changed")
                    with self.assertRaises(MilliframeError):
                        body.sha256  # noqa: B018 - nothing whole was sent, so no digest stands for it
                path.unlink()
                path, _ = large_file(folder)
            # Over a real upload: the store cuts the file short after its first piece, and the client says so as the file's.
            storage = _Storage(on_first_piece=lambda: os.truncate(path, 0))
            api = Api(storage.url)
            try:
                client = Client(api_key="test-key", base_url=api.url, max_retries=0)
                with self.assertRaises(ValidationError) as caught:
                    client.upload_file(path)
            finally:
                api.close()
                storage.close()
            self.assertEqual(caught.exception.code, "input_changed")

    def test_a_download_to_a_file_is_written_a_piece_at_a_time_and_named_once_it_holds(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path, digest = large_file(folder, "source.mp4")
            body = path.read_bytes()  # the store's copy, made before memory is measured
            storage = _Storage(serve=lambda attempt: (len(body), body))
            self.addCleanup(storage.close)
            job = job_binding(digest, f"{storage.url}/out/clip.mp4")
            target = Path(folder) / "nested" / "redacted.mp4"
            written, held = most_held(lambda: Client(api_key="test-key", base_url="https://api.example.invalid", max_retries=0).download_output(job, destination=target))
            self.assertEqual(written, target)
            self.assertEqual(sha256_bytes(target.read_bytes()), digest)
            self.assertEqual(leftovers(str(target.parent)), [])
        self.assertLess(held, HELD_AT_MOST, f"{held} bytes held at once to receive {LARGE_BYTES}")

    def test_a_download_that_fails_its_digest_or_stops_half_way_leaves_nothing_behind(self) -> None:
        good = b"the redacted clip, every byte of it" * 4096
        wrong = good[:-1] + b"?"
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "redacted.mp4"
            for case, serve in (("wrong bytes", lambda attempt: (len(wrong), wrong)), ("cut short", lambda attempt: (len(good), good[: len(good) // 2]))):
                storage = _Storage(serve=serve)
                try:
                    client = Client(api_key="test-key", base_url="https://api.example.invalid", max_retries=0)
                    job = job_binding(sha256_bytes(good), f"{storage.url}/out/clip.mp4")
                    for before in (None, b"what was there"):
                        with self.subTest(case, before=before):
                            if before is not None:
                                target.write_bytes(before)
                            with self.assertRaises(MilliframeError) as caught:
                                client.download_output(job, destination=target)
                            if case == "wrong bytes":
                                self.assertIsInstance(caught.exception, VerificationError)
                                self.assertEqual(caught.exception.codes, ("output_mismatch",))  # type: ignore[attr-defined]
                            else:
                                self.assertNotIsInstance(caught.exception, VerificationError)
                            self.assertEqual(target.read_bytes() if target.exists() else None, before, "what was there is left as it was")
                            self.assertEqual(leftovers(folder), [])
                    target.unlink()
                    # verify_digest=False hands over bytes that do not match, to be looked at: said, never silent.
                    if case == "wrong bytes":
                        self.assertEqual(client.download_output(job, destination=target, verify_digest=False), target)
                        self.assertEqual(target.read_bytes(), wrong)
                        target.unlink()
                finally:
                    storage.close()
            # A download cut short is asked for again, and the file starts over: what is written is the second answer whole.
            storage = _Storage(serve=lambda attempt: (len(good), good[:1000] if attempt == 1 else good))
            self.addCleanup(storage.close)
            client = Client(api_key="test-key", base_url="https://api.example.invalid", max_retries=1, retry_backoff_sec=0.001)
            client.download_output(job_binding(sha256_bytes(good), f"{storage.url}/out/clip.mp4"), destination=target)
            self.assertEqual((target.read_bytes(), storage.gets, leftovers(folder)), (good, 2, []))

    def test_a_file_written_whole_or_not_at_all(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out.pdf"
            _transfer.written_whole(target, b"%PDF-1.7 first", overwrite=False)
            with self.assertRaisesRegex(ValidationError, "already exists"):
                _transfer.written_whole(target, b"%PDF-1.7 second", overwrite=False)
            self.assertEqual(target.read_bytes(), b"%PDF-1.7 first")
            _transfer.written_whole(target, b"%PDF-1.7 third", overwrite=True)
            self.assertEqual(target.read_bytes(), b"%PDF-1.7 third")
            # A filesystem without hard links: the name is still made only where none is.
            other = Path(folder) / "other.pdf"
            with patch("os.link", side_effect=PermissionError("no hard links here")):
                _transfer.written_whole(other, b"%PDF-1.7 fourth", overwrite=False)
                with self.assertRaisesRegex(ValidationError, "already exists"):
                    _transfer.written_whole(other, b"%PDF-1.7 fifth", overwrite=False)
            self.assertEqual(other.read_bytes(), b"%PDF-1.7 fourth")
            # A write that fails leaves nothing behind, under either name.
            with patch("os.fsync", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(OSError):
                    _transfer.written_whole(Path(folder) / "never.pdf", b"%PDF-1.7 sixth", overwrite=False)
            self.assertFalse((Path(folder) / "never.pdf").exists())
            self.assertEqual(leftovers(folder), [])

    def test_bytes_go_out_as_they_are_and_are_digested_whole(self) -> None:
        data = bytes(range(256)) * 3000
        with _transfer.opened(memoryview(data), "a.bin") as body:
            self.assertIs(body.held is not None, True)
            self.assertEqual(body.sha256, sha256_bytes(data), "bytes held are their own digest, sent or not")
            self.assertEqual(b"".join(body.pieces()), data)
            self.assertEqual(body.sha256, sha256_bytes(data))
        with self.assertRaisesRegex(ValidationError, "does not exist"):
            with _transfer.opened(Path(tempfile.gettempdir()) / "no-such-file-here.bin"):
                pass
        with io.BytesIO(b"x") as handle:
            failing = _transfer.Body("broken.bin", 2, handle=handle)
            with patch.object(handle, "read", side_effect=OSError(5, "Input/output error")):
                with self.assertRaisesRegex(MilliframeError, "broken.bin could not be read"):
                    list(failing.pieces())


if __name__ == "__main__":
    unittest.main()
