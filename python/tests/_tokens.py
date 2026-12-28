"""Test doubles and token builders for the key, issuer and verification tests."""

from __future__ import annotations

import base64
import functools
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

from _flavors import AnyIssuer, AsyncFlavor, Flavor
from isis_sdk import FetchResponse, IssuerMetadata, IssuerOptions
from isis_sdk._effects import run, run_async
from isis_sdk._verify import TYPE_ASSERTION, VerifierContext, verify_token
from isis_sdk.aio import AsyncIssuer
from isis_sdk.issuer import Issuer
from isis_sdk.testing._signer import Signer

ISSUER = "https://isis.test"
JWKS_URI = f"{ISSUER}/jwks.json"
DISCOVERY_URI = f"{ISSUER}/.well-known/openid-configuration"
AUDIENCE = "https://app.test"
START = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
TOKEN_LIFETIME = timedelta(seconds=60)


@functools.cache
def signer(name: str) -> Signer:
    """Return the RSA signer called ``name``; generated once per test run."""
    return Signer(name)


def b64url(data: bytes) -> str:
    """Encode ``data`` as unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compact(header: Mapping[str, Any], payload: bytes, signing: Signer | None) -> str:
    """Build a compact JWS from a raw header and payload, signed by ``signing`` or unsigned."""
    head = b64url(json.dumps(dict(header)).encode())
    signing_input = f"{head}.{b64url(payload)}"
    if signing is None:
        return f"{signing_input}."
    signature = signing.private_key.sign(signing_input.encode(), PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64url(signature)}"


def standard_claims(**overrides: Any) -> dict[str, Any]:
    """Return valid claims for ``AUDIENCE`` issued at ``START``, with ``overrides`` applied."""
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "jti": "token-1",
        "iat": int(START.timestamp()),
        "exp": int((START + TOKEN_LIFETIME).timestamp()),
    }
    claims.update(overrides)
    return {name: value for name, value in claims.items() if value is not None}


def mint(
    signing: Signer, claims: Mapping[str, Any] | None = None, *, typ: str | None = TYPE_ASSERTION
) -> str:
    """Sign ``claims`` (the standard ones by default) with ``signing``."""
    return signing.sign(typ, standard_claims() if claims is None else claims)


class Timeline:
    """A controllable wall clock and monotonic clock that always move together."""

    def __init__(self) -> None:
        self.now = START
        self.monotonic = 1000.0

    def advance(self, delta: timedelta) -> None:
        """Move both clocks forward by ``delta``."""
        self.now += delta
        self.monotonic += delta.total_seconds()

    def clock(self) -> datetime:
        """Return the current wall-clock time."""
        return self.now


class KeyServer:
    """An in-memory HTTP server for the discovery document and the key set.

    Counts the key downloads in ``jwks_fetches``. ``fail`` makes key downloads answer a status
    or, with None, raise ``OSError``; ``recover`` restores them.
    """

    def __init__(self, *signers: Signer) -> None:
        self.signers = list(signers) or [signer("key-1")]
        self.jwks_fetches = 0
        self.discovery_issuer = ISSUER
        self.jwks_body: bytes | None = None
        self._failure: tuple[int | None] | None = None

    def __call__(self, url: str) -> FetchResponse:
        if url == DISCOVERY_URI:
            document = {"issuer": self.discovery_issuer, "jwks_uri": JWKS_URI}
            return FetchResponse(200, json.dumps(document).encode())
        if url != JWKS_URI:
            return FetchResponse(404, b"")
        self.jwks_fetches += 1
        if self._failure is not None:
            (status,) = self._failure
            if status is None:
                raise OSError("connection refused")
            return FetchResponse(status, b"")
        body = {"keys": [one.jwk() for one in self.signers]}
        return FetchResponse(200, self.jwks_body or json.dumps(body).encode())

    def fail(self, status: int | None) -> None:
        """Make key downloads answer ``status``, or raise ``OSError`` when it is None."""
        self._failure = (status,)

    def recover(self) -> None:
        """Make key downloads succeed again."""
        self._failure = None

    def rotate(self, new_signer: Signer) -> None:
        """Publish only ``new_signer``'s key from now on."""
        self.signers = [new_signer]


class AcceptAllReplays:
    """A replay store that never refuses."""

    def remember(self, key: str, expires_at: datetime) -> bool:
        """Accept every key."""
        return True


def build_issuer(
    flavor: Flavor, server: KeyServer, timeline: Timeline, **overrides: Any
) -> AnyIssuer:
    """Create an issuer of ``flavor`` that reads keys from ``server`` and time from ``timeline``."""
    settings: dict[str, Any] = {
        "fetcher": server,
        "clock": timeline.clock,
        "replay_store": AcceptAllReplays(),
    }
    settings.update(overrides)
    return flavor.issuer(
        IssuerMetadata(issuer=ISSUER, jwks_uri=JWKS_URI), IssuerOptions(**settings)
    )


def verify_raw(
    flavor: Flavor,
    issuer: AnyIssuer,
    raw: str,
    *,
    audience: str = AUDIENCE,
    token_type: str = TYPE_ASSERTION,
) -> dict[str, Any]:
    """Verify ``raw`` with the shared verifier of ``issuer``, through the driver of ``flavor``."""
    if isinstance(flavor, AsyncFlavor):
        async_issuer = cast(AsyncIssuer, issuer)
        steps = verify_token(async_issuer._context, raw, audience, token_type)
        payload = flavor.run(run_async(steps, async_issuer._keys, async_issuer._replays))
        return cast(dict[str, Any], payload)
    sync_issuer = cast(Issuer, issuer)
    context: VerifierContext = sync_issuer._context
    steps = verify_token(context, raw, audience, token_type)
    return run(steps, sync_issuer._keys, sync_issuer._replays)
