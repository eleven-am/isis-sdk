"""HTTP GET access for discovery and signing keys, as a replaceable function."""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import socket
import ssl
import threading
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from isis_sdk._version import __version__

HTTP_OK = 200
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_BYTES = 1 << 20
ALLOWED_SCHEMES = ("http", "https")
USER_AGENT = f"isis-sdk-python/{__version__}"
REQUEST_HEADERS = {"Accept": "application/json", "User-Agent": USER_AGENT}


@dataclass(frozen=True, slots=True)
class FetchResponse:
    """The status and body of one HTTP response."""

    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict, compare=False)


class Fetcher(Protocol):
    """Performs one HTTP GET with ``Accept: application/json``."""

    def __call__(self, url: str) -> FetchResponse:
        """Return the response for ``url``, redirects not followed.

        Raises ``OSError`` on a transport failure. The size limit is not its concern: `try_fetch`
        refuses a body over it.
        """
        ...


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Turns every redirect into an ordinary response by declining to follow it."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class _Deadline:
    """Cuts every connection of one request when its overall time runs out."""

    def __init__(self, seconds: float) -> None:
        self._sockets: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self.abort)
        self.expired = False

    def start(self) -> None:
        """Start counting."""
        self._timer.start()

    def cancel(self) -> None:
        """Stop counting; the request is over."""
        self._timer.cancel()

    def watch(self, connection: socket.socket) -> None:
        """Cut ``connection`` when the time runs out."""
        with self._lock:
            self._sockets.append(connection)
            if self.expired:
                _cut(connection)

    def abort(self) -> None:
        """Stop the HTTP exchange and cut any socket that arrives later."""
        with self._lock:
            self.expired = True
            for connection in self._sockets:
                _cut(connection)


def _cut(connection: socket.socket) -> None:
    with contextlib.suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, deadline: _Deadline, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._deadline = deadline

    def connect(self) -> None:
        super().connect()
        self._deadline.watch(self.sock)


class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, deadline: _Deadline, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._deadline = deadline

    def connect(self) -> None:
        super().connect()
        self._deadline.watch(self.sock)


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline: _Deadline) -> None:
        super().__init__()
        self._deadline = deadline

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_HTTPConnection, req, deadline=self._deadline)  # type: ignore[arg-type]


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, deadline: _Deadline, context: ssl.SSLContext | None) -> None:
        super().__init__(context=context)
        self._deadline = deadline
        self._context_for_connection = context

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(
            _HTTPSConnection,  # type: ignore[arg-type]
            req,
            deadline=self._deadline,
            context=self._context_for_connection,
        )


class UrllibFetcher:
    """The default `Fetcher`, built on the standard library.

    Every request sends ``User-Agent: isis-sdk-python/<version>``, since some edges, Cloudflare's
    among them, refuse the standard library's default agent. Redirects are returned as ordinary
    responses and never followed. The whole request, from connecting to the last byte of the
    body, must finish within ``timeout`` seconds. It reads at most ``DEFAULT_MAX_BYTES + 1`` bytes
    of a body, enough for `try_fetch` to refuse one over the limit.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._timeout = timeout
        self._ssl_context = ssl_context

    def __call__(self, url: str) -> FetchResponse:
        """Fetch ``url`` as `Fetcher` requires; only http and https URLs are accepted."""
        return self._send(url, REQUEST_HEADERS)

    def get(self, url: str, headers: Mapping[str, str]) -> FetchResponse:
        """Get a bounded response without following redirects."""
        return self._send(url, {**REQUEST_HEADERS, **headers})

    async def get_async(self, url: str, headers: Mapping[str, str]) -> FetchResponse:
        """Get a bounded response and abort its socket on cancellation."""
        deadline = _Deadline(self._timeout)
        try:
            return await asyncio.to_thread(
                self._send, url, {**REQUEST_HEADERS, **headers}, None, deadline
            )
        except asyncio.CancelledError:
            deadline.abort()
            raise

    def post_form(self, url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        """Post a bounded form without following redirects."""
        return self._send(
            url,
            {**REQUEST_HEADERS, "Content-Type": "application/x-www-form-urlencoded", **headers},
            body,
        )

    async def post_form_async(
        self, url: str, body: bytes, headers: Mapping[str, str]
    ) -> FetchResponse:
        """Post a bounded form and abort its socket when the caller cancels."""
        deadline = _Deadline(self._timeout)
        request_headers = {
            **REQUEST_HEADERS,
            "Content-Type": "application/x-www-form-urlencoded",
            **headers,
        }
        try:
            return await asyncio.to_thread(self._send, url, request_headers, body, deadline)
        except asyncio.CancelledError:
            deadline.abort()
            raise

    def _send(
        self,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None = None,
        deadline: _Deadline | None = None,
    ) -> FetchResponse:
        if not url.lower().startswith(tuple(f"{scheme}://" for scheme in ALLOWED_SCHEMES)):
            raise OSError(f"unsupported URL scheme in {url!r}")
        deadline = deadline or _Deadline(self._timeout)
        if deadline.expired:
            raise OSError("the request was cancelled")
        deadline.start()
        try:
            request = urllib.request.Request(url, data=body, headers=dict(headers))  # noqa: S310
            response = self._exchange(request, deadline)
        except (OSError, http.client.HTTPException, ValueError) as error:
            if deadline.expired:
                raise OSError(f"the request timed out after {self._timeout}s") from error
            if isinstance(error, OSError):
                raise
            raise OSError(f"malformed HTTP exchange: {error}") from error
        finally:
            deadline.cancel()
        if deadline.expired:
            raise OSError(f"the request timed out after {self._timeout}s")
        return response

    def _exchange(self, request: urllib.request.Request, deadline: _Deadline) -> FetchResponse:
        opener = urllib.request.build_opener(
            _RefuseRedirects(),
            _HTTPHandler(deadline),
            _HTTPSHandler(deadline, self._ssl_context),
        )
        try:
            with opener.open(request, timeout=self._timeout) as response:
                return FetchResponse(
                    response.status, self._read_limited(response), dict(response.headers.items())
                )
        except urllib.error.HTTPError as error:
            with error:
                return FetchResponse(
                    error.code, self._read_limited(error), dict(error.headers.items())
                )

    def _read_limited(self, response: Any) -> bytes:
        limited: bytes = response.read(DEFAULT_MAX_BYTES + 1)
        return limited


def try_fetch(fetcher: Fetcher, url: str) -> FetchResponse | OSError:
    """Call ``fetcher`` and return its response, or the ``OSError`` it raised.

    A body over ``DEFAULT_MAX_BYTES`` is an ``OSError`` whichever fetcher produced it.
    """
    try:
        response = fetcher(url)
    except OSError as error:
        return error
    if len(response.body) > DEFAULT_MAX_BYTES:
        return OSError(f"the response is larger than {DEFAULT_MAX_BYTES} bytes")
    return response
