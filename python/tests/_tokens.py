"""Test doubles and token builders for the key, issuer and verification tests."""

from __future__ import annotations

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
from isis_sdk._jws import encode_segment
from isis_sdk._verify import TYPE_ASSERTION, verify_token
from isis_sdk.aio import AsyncIssuer
from isis_sdk.fetch import HTTP_OK
from isis_sdk.issuer import Issuer
from isis_sdk.options import discovery_url
from isis_sdk.testing import FakeIssuer
from isis_sdk.testing._signer import Signer

ISSUER = "https://isis.test"
JWKS_URI = f"{ISSUER}/.well-known/jwks.json"
DISCOVERY_URI = discovery_url(ISSUER)
AUDIENCE = "https://app.test"
START = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
TOKEN_LIFETIME = timedelta(seconds=60)


@functools.cache
def signer(name: str) -> Signer:
    """Return the RSA signer called ``name``; generated once per test run."""
    return Signer(name)


def compact(header: Mapping[str, Any], payload: bytes, signing: Signer | None) -> str:
    """Build a compact JWS from a raw header and payload, signed by ``signing`` or unsigned."""
    head = encode_segment(json.dumps(dict(header)).encode())
    signing_input = f"{head}.{encode_segment(payload)}"
    if signing is None:
        return f"{signing_input}."
    signature = signing.private_key.sign(signing_input.encode(), PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{encode_segment(signature)}"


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


class KeyServer(FakeIssuer):
    """The fake issuer at ``ISSUER``, usable directly as a fetcher.

    It publishes ``signers`` (``signer("key-1")`` by default). ``fail`` makes key downloads answer
    a status or, with None, raise ``OSError``; ``recover`` restores them; ``rotate`` publishes
    only the new key; ``discovery_issuer`` is the issuer its discovery document names.
    """

    def __init__(self, *signers: Signer) -> None:
        super().__init__(url=ISSUER, signers=signers or [signer("key-1")])
        self.discovery_issuer = ISSUER

    def __call__(self, url: str) -> FetchResponse:
        return self.fetcher()(url)

    def discovery_document(self) -> dict[str, Any]:
        """Return the discovery document, naming ``discovery_issuer`` as the issuer."""
        return super().discovery_document() | {"issuer": self.discovery_issuer}

    def fail(self, status: int | None) -> None:
        """Make key downloads answer ``status``, or raise ``OSError`` when it is None."""
        self.fail_jwks(status)

    def recover(self) -> None:
        """Make key downloads succeed again."""
        self.fail_jwks(HTTP_OK)

    def rotate(self, new_signer: Signer) -> None:
        """Publish only ``new_signer``'s key from now on."""
        self._keys = [new_signer]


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
        async_verification = cast(AsyncIssuer, issuer)._verification
        steps = verify_token(async_verification.context, raw, audience, token_type)
        return cast(dict[str, Any], flavor.run(run_async(steps, async_verification)))
    verification = cast(Issuer, issuer)._verification
    steps = verify_token(verification.context, raw, audience, token_type)
    return run(steps, verification)
