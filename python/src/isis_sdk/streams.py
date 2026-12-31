"""Streams ticket requests using the issuer's service authentication."""

from __future__ import annotations

import asyncio
import base64
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol, TypeAlias
from urllib.parse import quote_plus, urlencode, urlsplit
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from isis_sdk._json import loads_strict
from isis_sdk._target import canonical_origin, normalized_target
from isis_sdk.errors import ConfigurationError, IsisError
from isis_sdk.fetch import DEFAULT_MAX_BYTES, FetchResponse, UrllibFetcher
from isis_sdk.options import IssuerMetadata

RESPONSE_TYPE = "https://isis.maix.ovh/token-types/isis-stream-read"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
NAMESPACE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
STREAM = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
PERSON = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
NIL_PERSON = "00000000-0000-0000-0000-000000000000"
PrivateSigningKey: TypeAlias = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


def valid_stream_namespace(value: str) -> bool:
    """Check the complete canonical namespace without normalizing it."""
    return NAMESPACE.fullmatch(value) is not None


def valid_stream_id(value: str) -> bool:
    """Check one canonical namespace followed by a slash and one stream component."""
    namespace, _, component = value.partition("/")
    return valid_stream_namespace(namespace) and STREAM.fullmatch(component) is not None


class PostForm(Protocol):
    """Send an HTTPS form with redirects disabled, returning a bounded response."""

    def __call__(self, url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        """Send one token request."""
        ...


@dataclass(frozen=True, slots=True)
class ClientSecret:
    """Authenticate a service with its existing OAuth client secret."""

    value: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class PrivateKey:
    """Authenticate a service by signing a fresh private_key_jwt assertion."""

    key: PrivateSigningKey = field(repr=False)
    kid: str


@dataclass(frozen=True, slots=True)
class IssuedStreamTicket:
    """A read ticket and its deadline, kept separate from OAuth Bearer credentials."""

    value: str = field(repr=False)
    expires_at: datetime


def _algorithm(key: PrivateSigningKey) -> str:
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key.curve, ec.SECP256R1):
        return "ES256"
    raise ConfigurationError(detail="Streams service signing supports RSA and P-256 keys")


def _basic_auth(client_id: str, secret: str) -> str:
    encoded = base64.b64encode(f"{quote_plus(client_id)}:{quote_plus(secret)}".encode())
    return f"Basic {encoded.decode('ascii')}"


def _is_https_origin(resource: str) -> bool:
    try:
        split = urlsplit(resource)
        return (
            split.scheme == "https"
            and bool(split.hostname)
            and canonical_origin(resource) == resource
        )
    except ValueError:
        return False


class ServiceClient:
    """A service role for requesting Streams read tickets with an existing service identity."""

    def __init__(
        self,
        metadata: IssuerMetadata,
        clock: Callable[[], datetime],
        client_id: str,
        auth: ClientSecret | PrivateKey,
        *,
        post_form: PostForm | None = None,
        dpop_key: PrivateSigningKey | None = None,
    ) -> None:
        if not metadata.token_endpoint or not client_id:
            raise ConfigurationError(detail="Streams requires a token endpoint and client id")
        if isinstance(auth, PrivateKey):
            _algorithm(auth.key)
            if not auth.kid:
                raise ConfigurationError(detail="private_key_jwt needs a key ID")
        elif not auth.value:
            raise ConfigurationError(detail="client secret is empty")
        self._metadata = metadata
        self._clock = clock
        self._id = client_id
        self._auth = auth
        self._post = post_form or UrllibFetcher().post_form
        self._dpop_key = dpop_key
        self._dpop_jwk = self._public_jwk(dpop_key) if dpop_key is not None else None

    def stream_ticket(self, resource: str, stream_id: str, recipient: str) -> IssuedStreamTicket:
        """Request one read ticket for a canonical stream and a stable person ID."""
        if (
            not _is_https_origin(resource)
            or not valid_stream_id(stream_id)
            or not PERSON.fullmatch(recipient)
            or recipient == NIL_PERSON
        ):
            raise ConfigurationError(
                detail="Streams needs an HTTPS origin, a stream ID and a person ID"
            )
        details = [{"type": "isis_stream_read", "stream_id": stream_id, "recipient": recipient}]
        form = {
            "grant_type": "client_credentials",
            "resource": resource,
            "authorization_details": json.dumps(details, separators=(",", ":")),
        }
        response, decoded = self._request(form)
        nonce = next(
            (value for name, value in response.headers.items() if name.lower() == "dpop-nonce"), ""
        )
        if self._dpop_key and nonce and decoded.get("error") == "use_dpop_nonce":
            response, decoded = self._request(form, nonce)
        if response.status != 200:
            reason = decoded.get("error")
            # Refuse to reflect issuer-controlled descriptions, which may contain a credential.
            raise IsisError(
                reason=reason
                if isinstance(reason, str) and reason.isidentifier()
                else "invalid_response"
            )
        value, seconds = decoded.get("access_token"), decoded.get("expires_in")
        if (
            not isinstance(value, str)
            or not value
            or decoded.get("token_type") != RESPONSE_TYPE
            or "refresh_token" in decoded
            or "id_token" in decoded
            or type(seconds) is not int
            or not 1 <= seconds <= 3600
        ):
            raise IsisError(
                reason="invalid_response", detail="the Streams ticket response is invalid"
            )
        return IssuedStreamTicket(
            value=value, expires_at=self._clock() + timedelta(seconds=seconds)
        )

    def _request(
        self, form: dict[str, str], nonce: str = ""
    ) -> tuple[FetchResponse, dict[str, object]]:
        form = {**form, "client_id": self._id}
        headers: dict[str, str] = {}
        now = int(self._clock().timestamp())
        if isinstance(self._auth, ClientSecret):
            headers["Authorization"] = _basic_auth(self._id, self._auth.value)
        else:
            form["client_assertion_type"] = ASSERTION_TYPE
            form["client_assertion"] = jwt.encode(
                {
                    "iss": self._id,
                    "sub": self._id,
                    "aud": self._metadata.issuer,
                    "iat": now,
                    "exp": now + 60,
                    "jti": str(uuid4()),
                },
                self._auth.key,
                algorithm=_algorithm(self._auth.key),
                headers={"kid": self._auth.kid},
            )
        if self._dpop_key is not None:
            headers["DPoP"] = self._dpop_proof(self._dpop_key, now, nonce)
        response = self._post(self._metadata.token_endpoint, urlencode(form).encode(), headers)
        if len(response.body) > DEFAULT_MAX_BYTES:
            raise IsisError(
                reason="invalid_response", detail="the token response exceeds its limit"
            )
        try:
            decoded = loads_strict(response.body)
        except ValueError as error:
            raise IsisError(
                reason="invalid_response", detail="the token response is not JSON"
            ) from error
        if not isinstance(decoded, dict):
            raise IsisError(reason="invalid_response", detail="the token response is not an object")
        return response, decoded

    @staticmethod
    def _public_jwk(key: PrivateSigningKey) -> dict[str, object]:
        _algorithm(key)
        if isinstance(key, rsa.RSAPrivateKey):
            encoded = RSAAlgorithm.to_jwk(key.public_key())
        else:
            encoded = ECAlgorithm.to_jwk(key.public_key())
        return dict(json.loads(encoded))

    def _dpop_proof(self, key: PrivateSigningKey, now: int, nonce: str) -> str:
        claims = {
            "htm": "POST",
            "htu": normalized_target(self._metadata.token_endpoint),
            "iat": now,
            "jti": str(uuid4()),
        }
        return jwt.encode(
            {**claims, **({"nonce": nonce} if nonce else {})},
            key,
            algorithm=_algorithm(key),
            headers={"typ": "dpop+jwt", "jwk": self._dpop_jwk},
        )


class AsyncServiceClient:
    """The asyncio counterpart of the Streams ticket service client."""

    def __init__(self, client: ServiceClient) -> None:
        self._client = client

    async def stream_ticket(
        self, resource: str, stream_id: str, recipient: str
    ) -> IssuedStreamTicket:
        """Request a ticket using the bounded transport in a worker thread."""
        return await asyncio.to_thread(self._client.stream_ticket, resource, stream_id, recipient)
