"""The default HTTP fetcher, against a real local server."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, ClassVar

import pytest

from isis_sdk import FetchResponse, UrllibFetcher
from isis_sdk.fetch import DEFAULT_MAX_BYTES, try_fetch

BODY = b'{"ok":true}'
DRIP_BYTES = 60
DRIP_INTERVAL = 0.1
DEADLINE = 0.5
DEADLINE_SLACK = 2.0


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
            self.respond(200, b"x" * (DEFAULT_MAX_BYTES + 1))
        elif self.path == "/at-limit":
            self.respond(200, b"x" * DEFAULT_MAX_BYTES)
        elif self.path == "/slow":
            time.sleep(1.0)
            self.respond(200, BODY)
        elif self.path == "/drip":
            self.drip()
        elif self.path == "/cut-error":
            self.send_response(500)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"zz\r\nnot a chunk\r\n")
            self.close_connection = True
        else:
            self.respond(500, b"")

    def respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def drip(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(DRIP_BYTES))
        self.end_headers()
        try:
            for _ in range(DRIP_BYTES):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(DRIP_INTERVAL)
        except OSError:
            return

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


def test_body_over_the_size_limit_is_refused_by_try_fetch(base_url: str) -> None:
    outcome = try_fetch(UrllibFetcher(), base_url + "/big")
    assert isinstance(outcome, OSError)
    assert "larger" in str(outcome)


def test_the_fetcher_stops_reading_one_byte_past_the_size_limit(base_url: str) -> None:
    assert len(UrllibFetcher()(base_url + "/big").body) == DEFAULT_MAX_BYTES + 1


def test_body_at_the_size_limit_is_returned(base_url: str) -> None:
    assert len(UrllibFetcher()(base_url + "/at-limit").body) == DEFAULT_MAX_BYTES


def test_slow_server_times_out(base_url: str) -> None:
    with pytest.raises(OSError, match="timed out"):
        UrllibFetcher(timeout=0.2)(base_url + "/slow")


def test_the_timeout_is_one_deadline_for_the_whole_request(base_url: str) -> None:
    started = time.monotonic()
    with pytest.raises(OSError, match="timed out"):
        UrllibFetcher(timeout=DEADLINE)(base_url + "/drip")
    assert time.monotonic() - started < DEADLINE + DEADLINE_SLACK


def test_a_failure_while_reading_an_error_body_is_an_oserror(base_url: str) -> None:
    with pytest.raises(OSError, match="malformed"):
        UrllibFetcher()(base_url + "/cut-error")


def test_a_url_the_transport_cannot_encode_is_an_oserror() -> None:
    with pytest.raises(OSError, match="malformed"):
        UrllibFetcher()("http://\u0100.test/")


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


def test_try_fetch_refuses_a_body_over_the_limit_from_any_fetcher() -> None:
    oversize = FetchResponse(200, b"x" * (DEFAULT_MAX_BYTES + 1))

    outcome = try_fetch(lambda url: oversize, "https://isis.test/")

    assert isinstance(outcome, OSError), f"got {outcome!r}"
