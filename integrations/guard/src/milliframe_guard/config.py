"""Where files go, read from the environment: ``milliframe.Client.from_env``, whose refusals are a
:class:`GuardConfigError` here.

Four variables, and exactly one of them set:

- ``MILLIFRAME_UNIX_SOCKET``: the socket of your own server (``mf-server --unix PATH`` in a ``--network=none``
  container, with the socket's folder mounted). Nothing leaves the machine.
- ``MILLIFRAME_SERVER_URL``: the address of your own server over TCP, such as ``http://127.0.0.1:8080``.
- ``MILLIFRAME_CLI``: the Milliframe CLI (``mf``) on this machine, by its path or its name on ``PATH``. It runs
  the packs that ``MILLIFRAME_PACKS`` names (pack files, or folders of them, separated as ``PATH`` is) under the
  licence that ``MILLIFRAME_LICENSE`` names, if they need one. Nothing leaves the machine, and no server runs.
- ``MILLIFRAME_API_KEY``: the Milliframe Cloud API (``MILLIFRAME_BASE_URL`` points it elsewhere, as in the SDK).

Two of them at once is refused: each sends your files to a different place, and the guard does not guess which.
"""

from __future__ import annotations

from typing import Mapping

from milliframe import Client, ValidationError

from .errors import GuardConfigError

ENV_UNIX_SOCKET = "MILLIFRAME_UNIX_SOCKET"
ENV_SERVER_URL = "MILLIFRAME_SERVER_URL"
ENV_CLI = "MILLIFRAME_CLI"
ENV_API_KEY = "MILLIFRAME_API_KEY"
ENV_BASE_URL = "MILLIFRAME_BASE_URL"
ENV_PACKS = "MILLIFRAME_PACKS"
ENV_LICENSE = "MILLIFRAME_LICENSE"


def client_from_env(environ: Mapping[str, str] | None = None, *, timeout: float | None = None) -> Client:
    """A ``milliframe.Client`` for the one destination the environment names (``Client.from_env``)."""
    try:
        return Client.from_env(environ, timeout=timeout)
    except ValidationError as err:
        raise GuardConfigError(str(err)) from None
