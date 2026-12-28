"""HTTP GET access for discovery and signing keys, as a replaceable function."""

from __future__ import annotations

import http.client
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_BYTES = 1 << 20
ALLOWED_SCHEMES = ("http", "https")


@dataclass(frozen=True, slots=True)
class FetchResponse:
    """The status and body of one HTTP response."""

    status: int
    body: bytes


class Fetcher(Protocol):
    """Performs one HTTP GET with ``Accept: application/json``."""

    def __call__(self, url: str) -> FetchResponse:
        """Return the response for ``url``, redirects not followed.

        Raises ``OSError`` on a transport failure, or when the body exceeds the size limit.
        """
        ...


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Turns every redirect into an ordinary response by declining to follow it."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class UrllibFetcher:
    """The default `Fetcher`, built on the standard library.

    Redirects are returned as ordinary responses and never followed. The request times out after
    ``timeout`` seconds, and a body larger than ``max_bytes`` raises ``OSError``.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._ssl_context = ssl_context

    def __call__(self, url: str) -> FetchResponse:
        """Fetch ``url`` as `Fetcher` requires; only http and https URLs are accepted."""
        if not url.lower().startswith(tuple(f"{scheme}://" for scheme in ALLOWED_SCHEMES)):
            raise OSError(f"unsupported URL scheme in {url!r}")
        request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310
        opener = urllib.request.build_opener(
            _RefuseRedirects(), urllib.request.HTTPSHandler(context=self._ssl_context)
        )
        try:
            with opener.open(request, timeout=self._timeout) as response:
                return FetchResponse(response.status, self._read_limited(response))
        except urllib.error.HTTPError as error:
            with error:
                return FetchResponse(error.code, self._read_limited(error))
        except http.client.HTTPException as error:
            raise OSError(f"malformed HTTP response: {error}") from error

    def _read_limited(self, response: Any) -> bytes:
        body: bytes = response.read(self._max_bytes + 1)
        if len(body) > self._max_bytes:
            raise OSError(f"the response is larger than {self._max_bytes} bytes")
        return body


def try_fetch(fetcher: Fetcher, url: str) -> FetchResponse | OSError:
    """Call ``fetcher`` and return its response, or the ``OSError`` it raised."""
    try:
        return fetcher(url)
    except OSError as error:
        return error
