"""The default fetcher names the SDK in every request, for discovery and for signing keys."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from isis_sdk import Issuer, IssuerOptions, UrllibFetcher, __version__
from isis_sdk.aio import AsyncIssuer
from isis_sdk.options import discovery_url
from isis_sdk.testing import FakeIssuer

EXPECTED_USER_AGENT = f"isis-sdk-python/{__version__}"
LOOPBACK = "127.0.0.1"
CERTIFICATE_LIFETIME = timedelta(days=1)


@dataclass
class TLSIssuer:
    """A fake issuer served over HTTPS on the loopback, recording each request's path and agent."""

    url: str
    trust: ssl.SSLContext
    seen: list[tuple[str, str | None]] = field(default_factory=list)

    def options(self) -> IssuerOptions:
        """Issuer options whose default fetcher trusts this server's certificate."""
        return IssuerOptions(fetcher=UrllibFetcher(ssl_context=self.trust))

    def agents_for(self, path: str) -> list[str | None]:
        """The User-Agent of every request made to ``path``."""
        return [agent for seen_path, agent in self.seen if seen_path == path]


def _self_signed(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, LOOPBACK)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CERTIFICATE_LIFETIME)
        .not_valid_after(now + CERTIFICATE_LIFETIME)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(LOOPBACK))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    certificate_path = directory / "server.pem"
    key_path = directory / "server.key"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return certificate_path, key_path


def _handler_for(issuer: TLSIssuer, fake: FakeIssuer) -> type[BaseHTTPRequestHandler]:
    answer = fake.fetcher()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            issuer.seen.append((self.path, self.headers.get("User-Agent")))
            response = answer(issuer.url + self.path)
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

        def log_message(self, format: str, *args: Any) -> None:
            """Keep the test output quiet."""

    return Handler


@pytest.fixture
def tls_issuer(tmp_path: Path) -> Iterator[TLSIssuer]:
    certificate_path, key_path = _self_signed(tmp_path)
    server = HTTPServer((LOOPBACK, 0), BaseHTTPRequestHandler)
    url = f"https://{LOOPBACK}:{server.server_address[1]}"
    trust = ssl.create_default_context(cafile=str(certificate_path))
    issuer = TLSIssuer(url=url, trust=trust)
    server.RequestHandlerClass = _handler_for(issuer, FakeIssuer(url=url))
    serving = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    serving.load_cert_chain(certificate_path, key_path)
    server.socket = serving.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield issuer
    server.shutdown()
    server.server_close()
    thread.join()


def _paths(issuer: TLSIssuer) -> tuple[str, str]:
    discovery_path = discovery_url(issuer.url).removeprefix(issuer.url)
    jwks_path = FakeIssuer(url=issuer.url).jwks_uri.removeprefix(issuer.url)
    return discovery_path, jwks_path


def test_discovery_and_key_downloads_name_the_sdk(tls_issuer: TLSIssuer) -> None:
    Issuer.discover(tls_issuer.url, tls_issuer.options()).ready()
    discovery_path, jwks_path = _paths(tls_issuer)
    assert tls_issuer.agents_for(discovery_path) == [EXPECTED_USER_AGENT]
    assert tls_issuer.agents_for(jwks_path) == [EXPECTED_USER_AGENT]


def test_async_discovery_and_key_downloads_name_the_sdk(tls_issuer: TLSIssuer) -> None:
    async def discover_and_load() -> None:
        issuer = await AsyncIssuer.discover(tls_issuer.url, tls_issuer.options())
        await issuer.ready()

    asyncio.run(discover_and_load())
    discovery_path, jwks_path = _paths(tls_issuer)
    assert tls_issuer.agents_for(discovery_path) == [EXPECTED_USER_AGENT]
    assert tls_issuer.agents_for(jwks_path) == [EXPECTED_USER_AGENT]
