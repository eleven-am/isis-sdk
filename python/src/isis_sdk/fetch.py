"""HTTP GET access for discovery and signing keys, as a replaceable function."""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Protocol

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_BYTES = 1 << 20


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
        """Fetch ``url`` as `Fetcher` requires."""
        raise NotImplementedError
