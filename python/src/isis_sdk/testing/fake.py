"""A fake isis issuer for tests: serves discovery and keys in memory and mints tokens."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from isis_sdk.caller import Caller
from isis_sdk.fetch import Fetcher
from isis_sdk.options import IssuerMetadata, IssuerOptions

DEFAULT_URL = "https://isis.test"
ASSERTION_LIFETIME = timedelta(seconds=60)
ACCESS_TOKEN_LIFETIME = timedelta(hours=1)


class FakeIssuer:
    """An in-memory isis issuer that apps can point their verifiers at in tests.

    ``jwks_fetches`` counts the key downloads its fetcher served. Claim shapes follow the Go
    ``isistest`` package: assertions live 60 seconds with scopes sorted and joined by spaces, and
    access tokens carry ``groups`` but not ``credential``.
    """

    url: str
    jwks_uri: str
    jwks_fetches: int

    def __init__(
        self, *, url: str = DEFAULT_URL, clock: Callable[[], datetime] | None = None
    ) -> None:
        """Create an issuer at ``url`` with a fresh key; ``clock`` defaults to the system clock."""
        raise NotImplementedError

    def metadata(self) -> IssuerMetadata:
        """Return the metadata describing this issuer."""
        raise NotImplementedError

    def discovery_document(self) -> dict[str, Any]:
        """Return the discovery document this issuer serves."""
        raise NotImplementedError

    def jwks(self) -> dict[str, Any]:
        """Return the JWKS this issuer currently serves."""
        raise NotImplementedError

    def fetcher(self) -> Fetcher:
        """Return a `Fetcher` answering discovery and JWKS requests in memory and 404 otherwise."""
        raise NotImplementedError

    def fail_jwks(self, status: int | None) -> None:
        """Make key downloads answer ``status``, or raise ``OSError`` when None.

        Passing 200 restores normal service.
        """
        raise NotImplementedError

    def rotate_key(self) -> None:
        """Replace the signing key with a new one, as isis does when it rotates keys."""
        raise NotImplementedError

    def options(self, **overrides: Any) -> IssuerOptions:
        """Return `IssuerOptions` with this issuer's fetcher and clock set, then ``overrides``."""
        raise NotImplementedError

    def standard_claims(self, audience: str, lifetime: timedelta) -> dict[str, Any]:
        """Return ``iss``, ``aud``, ``iat``, ``exp`` and ``jti`` claims valid for ``lifetime``."""
        raise NotImplementedError

    def sign(self, typ: str | None, claims: Mapping[str, Any], *, kid: str | None = None) -> str:
        """Sign arbitrary ``claims`` with the current key; ``typ`` and ``kid`` set the headers."""
        raise NotImplementedError

    def assertion_for(self, audience: str, caller: Caller) -> str:
        """Mint an assertion for ``caller`` bound to ``GET {audience}/``."""
        raise NotImplementedError

    def assertion_bound_to(self, audience: str, caller: Caller, method: str, target: str) -> str:
        """Mint an assertion for ``caller`` bound to ``method`` and ``target``.

        They become the ``htm`` and ``htu`` claims.
        """
        raise NotImplementedError

    def access_token(
        self,
        resource: str,
        caller: Caller,
        *,
        lifetime: timedelta = ACCESS_TOKEN_LIFETIME,
        thumbprint: str = "",
        auth_time: datetime | None = None,
        acr: str = "",
        amr: Sequence[str] | None = None,
    ) -> str:
        """Mint an ``at+jwt`` access token for ``caller`` and ``resource``.

        A non-empty ``thumbprint`` adds a ``cnf.jkt`` binding.
        """
        raise NotImplementedError
