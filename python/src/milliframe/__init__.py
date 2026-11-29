"""The Milliframe client.

The API is not open yet. This release does one thing: it asks the API whether
it is open. Models, prices and docs: https://milliframe.com
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

__version__ = "0.0.1"
__all__ = ["BASE_URL", "MilliframeError", "Status", "__version__", "status"]

#: Where the API answers.
BASE_URL = "https://api.milliframe.com"


class MilliframeError(Exception):
    """The API could not be reached, or its answer could not be read."""


@dataclass(frozen=True)
class Status:
    """What the API says about itself."""

    #: ``"not_open"`` until the API opens, ``"ok"`` once it has.
    status: str
    #: The same in a sentence.
    message: str

    @property
    def open(self) -> bool:
        """True once the API can be called."""
        return self.status == "ok"


def status(*, base_url: str = BASE_URL, timeout: float = 10.0) -> Status:
    """Ask the API whether it is open: one GET request to ``/v1/status``.

    Nothing about you or your machine is sent beyond what any HTTP request
    carries. Raises :class:`MilliframeError` if the API cannot be reached or
    answers with anything but a status.
    """
    url = base_url.rstrip("/") + "/v1/status"
    if not url.startswith(("https://", "http://")):
        raise MilliframeError(f"{base_url!r} is not an http or https address.")
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"milliframe-python/{__version__}"},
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
    return Status(status=body["status"], message=body["message"])
