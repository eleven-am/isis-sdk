"""A fake isis issuer for tests: serves discovery and keys in memory and mints tokens."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from isis_sdk._verify import TYPE_ACCESS_TOKEN, TYPE_ASSERTION
from isis_sdk.caller import Caller, Person, Service
from isis_sdk.fetch import HTTP_OK, Fetcher, FetchResponse
from isis_sdk.options import IssuerMetadata, IssuerOptions, discovery_url, system_clock
from isis_sdk.testing._signer import Signer

DEFAULT_URL = "https://isis.test"
ASSERTION_LIFETIME = timedelta(seconds=60)
ACCESS_TOKEN_LIFETIME = timedelta(hours=1)
JWKS_PATH = "/.well-known/jwks.json"
HTTP_NOT_FOUND = 404


@dataclass(frozen=True, slots=True)
class AccessTokenOptions:
    """The optional claims of a minted access token.

    A non-empty ``thumbprint`` adds a ``cnf.jkt`` binding; ``auth_time`` must be timezone-aware
    (a naive value makes minting raise ``ValueError``); ``acr`` and ``amr`` are omitted when empty.
    """

    lifetime: timedelta = ACCESS_TOKEN_LIFETIME
    thumbprint: str = ""
    auth_time: datetime | None = None
    acr: str = ""
    amr: tuple[str, ...] = ()


class FakeIssuer:
    """An in-memory isis issuer that apps can point their verifiers at in tests.

    ``jwks_fetches`` counts the requests its fetcher answered for the key set, failed ones
    included. While ``jwks_body`` is set, the key-set request answers those bytes instead of the
    issuer's keys, for tests of malformed key sets. Claim shapes follow the Go ``isistest``
    package: assertions live 60 seconds with scopes sorted and joined by spaces, and access
    tokens carry ``groups`` but not ``credential``.
    """

    url: str
    jwks_uri: str
    jwks_fetches: int
    jwks_body: bytes | None

    def __init__(
        self,
        *,
        url: str = DEFAULT_URL,
        clock: Callable[[], datetime] | None = None,
        signers: Sequence[Signer] | None = None,
    ) -> None:
        """Create an issuer at ``url``; ``clock`` defaults to the system clock.

        It signs with ``signers`` (the last one signs tokens) or, by default, with one fresh key.
        """
        self.url = url
        self.jwks_uri = url.rstrip("/") + JWKS_PATH
        self.jwks_fetches = 0
        self.jwks_body = None
        self._clock = clock or system_clock
        self._keys = list(signers) if signers else [_new_signer()]
        self._jwks_status: int | None = HTTP_OK

    def metadata(self) -> IssuerMetadata:
        """Return the metadata describing this issuer."""
        document = self.discovery_document()
        return IssuerMetadata(
            issuer=document["issuer"],
            jwks_uri=document["jwks_uri"],
            token_endpoint=document["token_endpoint"],
            authorization_endpoint=document["authorization_endpoint"],
        )

    def discovery_document(self) -> dict[str, Any]:
        """Return the discovery document this issuer serves."""
        base = self.url.rstrip("/")
        return {
            "issuer": self.url,
            "jwks_uri": self.jwks_uri,
            "token_endpoint": base + "/oauth2/token",
            "authorization_endpoint": base + "/oauth2/authorize",
        }

    def jwks(self) -> dict[str, Any]:
        """Return the JWKS this issuer currently serves."""
        return {"keys": [key.jwk() for key in self._keys]}

    def fetcher(self) -> Fetcher:
        """Return a `Fetcher` answering discovery and JWKS requests in memory and 404 otherwise."""
        discovery_uri = discovery_url(self.url)

        def fetch(url: str) -> FetchResponse:
            if url == discovery_uri:
                return FetchResponse(HTTP_OK, _json_bytes(self.discovery_document()))
            if url == self.jwks_uri:
                return self._serve_jwks()
            return FetchResponse(HTTP_NOT_FOUND, b"")

        return fetch

    def fail_jwks(self, status: int) -> None:
        """Make key downloads answer the HTTP ``status`` until ``restore_jwks`` is called."""
        self._jwks_status = status

    def go_offline(self) -> None:
        """Make key downloads raise ``OSError``, like an unreachable isis, until restored."""
        self._jwks_status = None

    def restore_jwks(self) -> None:
        """Make key downloads succeed again."""
        self._jwks_status = HTTP_OK

    def rotate_key(self) -> None:
        """Replace the signing key with a new one, as isis does when it rotates keys.

        Earlier keys stay in the served key set, so tokens signed before still verify.
        """
        self._keys.append(_new_signer())

    def options(self, **overrides: Any) -> IssuerOptions:
        """Return `IssuerOptions` with this issuer's fetcher and clock set, then ``overrides``."""
        return replace(IssuerOptions(fetcher=self.fetcher(), clock=self._clock), **overrides)

    def standard_claims(self, audience: str, lifetime: timedelta) -> dict[str, Any]:
        """Return the registered claims (iss, aud, iat, nbf, exp, jti) valid for ``lifetime``."""
        issued_at = self._clock()
        return {
            "iss": self.url,
            "aud": audience,
            "iat": int(issued_at.timestamp()),
            "nbf": int(issued_at.timestamp()),
            "exp": int((issued_at + lifetime).timestamp()),
            "jti": str(uuid.uuid4()),
        }

    def sign(self, typ: str | None, claims: Mapping[str, Any], *, kid: str | None = None) -> str:
        """Sign arbitrary ``claims`` with the current key; ``typ`` and ``kid`` set the headers."""
        return self._keys[-1].sign(typ, claims, key_id=kid)

    def assertion_for(self, audience: str, caller: Caller) -> str:
        """Mint an assertion for ``caller`` bound to ``GET {audience}/``."""
        return self.assertion_bound_to(audience, caller, "GET", audience.rstrip("/") + "/")

    def assertion_bound_to(self, audience: str, caller: Caller, method: str, target: str) -> str:
        """Mint an assertion for ``caller`` bound to ``method`` and ``target``.

        They become the ``htm`` and ``htu`` claims.
        """
        claims = self.standard_claims(audience, ASSERTION_LIFETIME)
        claims.update(_caller_claims(caller))
        claims["htm"] = method
        claims["htu"] = target
        return self.sign(TYPE_ASSERTION, claims)

    def access_token(
        self,
        resource: str,
        caller: Caller,
        options: AccessTokenOptions = AccessTokenOptions(),
    ) -> str:
        """Mint an ``at+jwt`` access token for ``caller`` and ``resource``.

        ``options`` sets the lifetime and the optional claims. Raises ``ValueError`` for a naive
        ``auth_time``.
        """
        claims = self.standard_claims(resource, options.lifetime)
        claims.update(_caller_claims(caller))
        del claims["credential"]
        claims["client_id"] = caller.client_id
        claims["scope"] = _scope_claim(caller)
        claims["groups"] = list(caller.groups)
        if options.auth_time is not None:
            claims["auth_time"] = int(_aware(options.auth_time).timestamp())
        _set_unless_empty(claims, "acr", options.acr)
        if options.amr:
            claims["amr"] = list(options.amr)
        if options.thumbprint:
            claims["cnf"] = {"jkt": options.thumbprint}
        return self.sign(TYPE_ACCESS_TOKEN, claims)

    def _serve_jwks(self) -> FetchResponse:
        self.jwks_fetches += 1
        if self._jwks_status is None:
            raise OSError("the fake issuer is offline")
        if self._jwks_status != HTTP_OK:
            return FetchResponse(self._jwks_status, b"")
        if self.jwks_body is not None:
            return FetchResponse(HTTP_OK, self.jwks_body)
        return FetchResponse(HTTP_OK, _json_bytes(self.jwks()))


def _aware(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("auth_time must be timezone-aware")
    return moment


def _new_signer() -> Signer:
    return Signer(f"isis-{uuid.uuid4()}")


def _json_bytes(document: Mapping[str, Any]) -> bytes:
    return json.dumps(document).encode()


def _scope_claim(caller: Caller) -> str:
    return " ".join(sorted(caller.scopes))


def _set_unless_empty(claims: dict[str, Any], name: str, value: str) -> None:
    if value:
        claims[name] = value


def _caller_claims(caller: Caller) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "sub": caller.subject,
        "credential": str(caller.credential),
        "subject_type": str(caller.kind),
    }
    _set_unless_empty(claims, "client_id", caller.client_id)
    _set_unless_empty(claims, "scope", _scope_claim(caller))
    if caller.groups:
        claims["groups"] = list(caller.groups)
    if caller.actor:
        claims["act"] = {"sub": caller.actor}
    if caller.person is not None:
        claims.update(_person_claims(caller.person))
    if caller.service is not None:
        claims.update(_service_claims(caller.service))
    return claims


def _person_claims(person: Person) -> dict[str, Any]:
    claims: dict[str, Any] = {"email_verified": person.email_verified}
    _set_unless_empty(claims, "email", person.email)
    _set_unless_empty(claims, "name", person.name)
    _set_unless_empty(claims, "given_name", person.given_name)
    _set_unless_empty(claims, "family_name", person.family_name)
    _set_unless_empty(claims, "picture", person.picture)
    return claims


def _service_claims(service: Service) -> dict[str, Any]:
    claims: dict[str, Any] = {}
    _set_unless_empty(claims, "service_name", service.name)
    _set_unless_empty(claims, "service_slug", service.slug)
    _set_unless_empty(claims, "owner_id", service.owner_id)
    return claims
