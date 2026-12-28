"""The default HTTP fetcher, against a real local server."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, ClassVar

import pytest

from isis_sdk import FetchResponse, UrllibFetcher
from isis_sdk.fetch import try_fetch

BODY = b'{"ok":true}'


class Handler(BaseHTTPRequestHandler):
    requests: ClassVar[list[tuple[str, str | None]]] = []

    def do_GET(self) -> None:
        Handler.requests.append((self.path, self.headers.get("Accept")))
        if self.path == "/ok":
            self.respond(200, BODY)
        elif self.path == "/missing":
            self.respond(404, b"nope")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.end_headers()
        elif self.path == "/big":
            self.respond(200, b"x" * 2048)
        elif self.path == "/slow":
            time.sleep(1.0)
            self.respond(200, BODY)
        else:
            self.respond(500, b"")

    def respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the test output quiet."""


@pytest.fixture
def base_url() -> Iterator[str]:
    Handler.requests = []
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join()


def test_success_returns_status_and_body_and_asks_for_json(base_url: str) -> None:
    assert UrllibFetcher()(base_url + "/ok") == FetchResponse(200, BODY)
    assert Handler.requests == [("/ok", "application/json")]


def test_error_status_is_returned_not_raised(base_url: str) -> None:
    assert UrllibFetcher()(base_url + "/missing") == FetchResponse(404, b"nope")


def test_redirect_is_returned_and_not_followed(base_url: str) -> None:
    assert UrllibFetcher()(base_url + "/redirect").status == 302
    assert [path for path, _ in Handler.requests] == ["/redirect"]


def test_body_over_the_size_limit_raises(base_url: str) -> None:
    with pytest.raises(OSError, match="larger"):
        UrllibFetcher(max_bytes=2047)(base_url + "/big")


def test_body_at_the_size_limit_is_returned(base_url: str) -> None:
    assert len(UrllibFetcher(max_bytes=2048)(base_url + "/big").body) == 2048


def test_slow_server_times_out(base_url: str) -> None:
    with pytest.raises(OSError, match="timed out"):
        UrllibFetcher(timeout=0.2)(base_url + "/slow")


def test_unreachable_server_raises_oserror() -> None:
    with pytest.raises(OSError, match=r"refused|Connection"):
        UrllibFetcher(timeout=1)("http://127.0.0.1:1/")


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.test/x", "/relative", ""])
def test_non_http_urls_are_refused(url: str) -> None:
    with pytest.raises(OSError, match="unsupported"):
        UrllibFetcher()(url)


def test_try_fetch_returns_the_error_instead_of_raising() -> None:
    def failing(url: str) -> FetchResponse:
        raise ConnectionError(url)

    outcome = try_fetch(failing, "https://isis.test/x")
    assert isinstance(outcome, ConnectionError)


def test_try_fetch_returns_the_response() -> None:
    assert try_fetch(lambda url: FetchResponse(200, url.encode()), "u") == FetchResponse(200, b"u")
