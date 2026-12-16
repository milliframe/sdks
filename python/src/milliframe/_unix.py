"""HTTP over one Unix domain socket: what ``mf-server --unix PATH`` listens on."""

from __future__ import annotations

import functools
import http.client
import socket
import urllib.request
from typing import Any, Callable


class _UnixSocketConnection(http.client.HTTPConnection):
    """HTTP/1.1 whose transport is a Unix domain socket."""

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


def unix_socket_opener(socket_path: str) -> Callable[..., Any]:
    """``urlopen`` over one Unix socket. No proxy is ever consulted: a proxy cannot reach a socket file."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _UnixSocketHandler(socket_path)).open
