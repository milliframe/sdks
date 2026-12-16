"""The client against a small server on this machine: every answer it must read or refuse."""

from __future__ import annotations

import json
import os
import re
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import milliframe
from milliframe import MilliframeError, ServiceUnavailableError, Status, status

NOT_OPEN = {"status": "not_open", "message": "The API is not open yet."}


class Handler(BaseHTTPRequestHandler):
    """Answers with whatever the test put on the server, and keeps what was asked."""

    def do_GET(self) -> None:  # noqa: N802
        self.server.seen.append((self.path, dict(self.headers)))  # type: ignore[attr-defined]
        code, body = self.server.answer  # type: ignore[attr-defined]
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        """Keep the test output clean."""


class StatusTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.seen = []  # type: ignore[attr-defined]
        self.server.answer = (200, json.dumps(NOT_OPEN).encode())  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def answer(self, code: int, body: object) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.server.answer = (code, raw)  # type: ignore[attr-defined]

    def test_not_open(self) -> None:
        got = status(base_url=self.base)
        self.assertEqual(got, Status(status="not_open", message="The API is not open yet."))
        self.assertFalse(got.open)

    def test_open(self) -> None:
        self.answer(200, {"status": "ok", "message": "The API is open."})
        self.assertTrue(status(base_url=self.base).open)

    def test_asks_one_address_and_says_who_it_is(self) -> None:
        status(base_url=self.base + "/")
        self.assertEqual(len(self.server.seen), 1)  # type: ignore[attr-defined]
        path, headers = self.server.seen[0]  # type: ignore[attr-defined]
        self.assertEqual(path, "/v1/status")
        self.assertEqual(headers["User-Agent"], f"milliframe-python/{milliframe.__version__}")
        self.assertEqual(headers["Accept"], "application/json")

    def test_extra_fields_are_ignored(self) -> None:
        self.answer(200, {**NOT_OPEN, "later": 1})
        self.assertEqual(status(base_url=self.base).status, "not_open")

    def test_an_error_code_is_an_error(self) -> None:
        for code in (404, 500, 503):
            self.answer(code, {"error": "x", "message": "y"})
            with self.assertRaisesRegex(MilliframeError, f"HTTP {code}"):
                status(base_url=self.base)

    def test_an_error_code_is_the_clients_own_error_and_is_asked_once(self) -> None:
        # status() is the client's GET /v1/status: an error status is the typed error, never retried.
        self.answer(503, {"error": "not_open", "message": "The API is not open yet."})
        with self.assertRaises(ServiceUnavailableError) as caught:
            status(base_url=self.base)
        self.assertEqual((caught.exception.status_code, caught.exception.code), (503, "not_open"))
        self.assertEqual(len(self.server.seen), 1)  # type: ignore[attr-defined]

    def test_no_key_is_sent_whatever_the_environment_holds(self) -> None:
        with patch.dict(os.environ, {"MILLIFRAME_API_KEY": "mf_key_from_the_environment"}):
            status(base_url=self.base)
        _, headers = self.server.seen[-1]  # type: ignore[attr-defined]
        self.assertNotIn("Authorization", headers)

    def test_not_json_is_an_error(self) -> None:
        self.answer(200, b"<html>hello</html>")
        with self.assertRaisesRegex(MilliframeError, "did not answer with JSON"):
            status(base_url=self.base)

    def test_json_without_a_status_is_an_error(self) -> None:
        for body in ({}, {"status": "ok"}, {"status": 1, "message": "x"}, ["not_open"], "ok", None):
            self.answer(200, body)
            with self.assertRaisesRegex(MilliframeError, "without a status"):
                status(base_url=self.base)

    def test_nothing_listening_is_an_error(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            free = probe.getsockname()[1]
        with self.assertRaisesRegex(MilliframeError, "could not be reached"):
            status(base_url=f"http://127.0.0.1:{free}", timeout=2)

    def test_only_http_addresses(self) -> None:
        for base in ("file:///etc", "ftp://example.com", "api.milliframe.com"):
            with self.assertRaisesRegex(MilliframeError, "not an http or https address"):
                status(base_url=base)

    def test_the_default_address(self) -> None:
        self.assertEqual(milliframe.BASE_URL, "https://api.milliframe.com")

    def test_one_version_in_both_places(self) -> None:
        """The version is written in the module and in pyproject.toml: they must agree."""
        project = (Path(__file__).parent.parent / "pyproject.toml").read_text()
        written = re.search(r'^version = "([^"]+)"$', project, re.MULTILINE)
        self.assertIsNotNone(written)
        self.assertEqual(written.group(1), milliframe.__version__)  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
