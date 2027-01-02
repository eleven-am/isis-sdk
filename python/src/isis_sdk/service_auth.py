"""OAuth service authentication and the bounded token transport contract."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from typing import Protocol, TypeAlias
from urllib.parse import quote_plus, urlencode
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from isis_sdk._json import loads_strict
from isis_sdk._target import normalized_target
from isis_sdk.errors import ConfigurationError, IsisError
from isis_sdk.fetch import DEFAULT_MAX_BYTES, FetchResponse
from isis_sdk.options import IssuerMetadata

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
PrivateSigningKey: TypeAlias = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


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


class AsyncPostForm(Protocol):
    """Send an HTTPS form with an async, bounded transport that does not follow redirects."""

    async def __call__(self, url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        """Send one token request and support cancellation."""
        ...


def _algorithm(key: PrivateSigningKey) -> str:
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key.curve, ec.SECP256R1):
        return "ES256"
    raise ConfigurationError(detail="Streams service signing supports RSA and P-256 keys")


def _basic_auth(client_id: str, secret: str) -> str:
    encoded = base64.b64encode(f"{quote_plus(client_id)}:{quote_plus(secret)}".encode())
    return f"Basic {encoded.decode('ascii')}"


@dataclass(frozen=True, slots=True)
class ApprovalProof:
    """Optional nonce and consume credential for a single DPoP request."""

    nonce: str = ""
    access_token: str = field(default="", repr=False)


class ServiceAuthentication:
    """Build token requests with an existing service identity and optional DPoP key."""

    def __init__(
        self,
        metadata: IssuerMetadata,
        clock: Callable[[], datetime],
        client_id: str,
        auth: ClientSecret | PrivateKey,
        *,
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
        self._dpop_key = dpop_key
        self._dpop_jwk = self._public_jwk(dpop_key) if dpop_key is not None else None

    @property
    def issuer(self) -> str:
        """The configured issuer identifier."""
        return self._metadata.issuer

    def resource_headers(self, url: str, token: str, nonce: str = "") -> dict[str, str]:
        """Build a Bearer or proof-bound authorization for a resource GET."""
        if self._dpop_key is None:
            return {"Authorization": f"Bearer {token}"}
        digest = base64.urlsafe_b64encode(sha256(token.encode()).digest()).rstrip(b"=").decode()
        proof = self._dpop_proof(
            self._dpop_key,
            int(self._clock().timestamp()),
            nonce,
            {"htm": "GET", "htu": normalized_target(url), "ath": digest},
        )
        return {"Authorization": f"DPoP {token}", "DPoP": proof}

    @property
    def proves_key(self) -> bool:
        """Whether the service has a DPoP key for token requests."""
        return self._dpop_key is not None

    def form_request(
        self, form: dict[str, str], nonce: str = ""
    ) -> tuple[str, bytes, dict[str, str]]:
        """Build the authenticated token request, with a fresh assertion or proof."""
        form = {**form, "client_id": self._id}
        headers: dict[str, str] = {}
        now = int(self._clock().timestamp())
        if isinstance(self._auth, ClientSecret):
            headers["Authorization"] = _basic_auth(self._id, self._auth.value)
        else:
            self._assert_client(form, now, self._metadata.issuer)
        if self._dpop_key is not None:
            headers["DPoP"] = self._dpop_proof(self._dpop_key, now, nonce)
        return self._metadata.token_endpoint, urlencode(form).encode(), headers

    @property
    def client_id(self) -> str:
        """The confidential OAuth client ID."""
        return self._id

    @property
    def proof_key_id(self) -> str:
        """Return the public DPoP thumbprint or an empty string when no key is set."""
        jwk = self._dpop_jwk
        if jwk is None:
            return ""
        names = ("e", "kty", "n") if jwk.get("kty") == "RSA" else ("crv", "kty", "x", "y")
        canonical = json.dumps(
            {name: jwk[name] for name in names}, sort_keys=True, separators=(",", ":")
        )
        return base64.urlsafe_b64encode(sha256(canonical.encode()).digest()).decode().rstrip("=")

    def approval_form(
        self, url: str, form: dict[str, str], proof: ApprovalProof
    ) -> tuple[str, bytes, dict[str, str]]:
        """Build one Isis approval request using posted secrets or an exact endpoint assertion."""
        if self._dpop_key is None:
            raise ConfigurationError(detail="approval requests require DPoP")
        form = {**form, "client_id": self._id}
        headers: dict[str, str] = {}
        now = int(self._clock().timestamp())
        if isinstance(self._auth, ClientSecret):
            form["client_secret"] = self._auth.value
        else:
            self._assert_client(form, now, url)
        target = {"htm": "POST", "htu": normalized_target(url)}
        if proof.access_token:
            token_hash = sha256(proof.access_token.encode()).digest()
            target["ath"] = base64.urlsafe_b64encode(token_hash).decode().rstrip("=")
            headers["Authorization"] = f"DPoP {proof.access_token}"
        headers["DPoP"] = self._dpop_proof(self._dpop_key, now, proof.nonce, target)
        return url, urlencode(form).encode(), headers

    def _assert_client(self, form: dict[str, str], now: int, audience: str) -> None:
        auth = self._auth
        if not isinstance(auth, PrivateKey):
            raise ConfigurationError(detail="client signing requires a private key")
        form["client_assertion_type"] = ASSERTION_TYPE
        form["client_assertion"] = jwt.encode(
            {
                "iss": self._id,
                "sub": self._id,
                "aud": audience,
                "iat": now,
                "exp": now + 60,
                "jti": str(uuid4()),
            },
            auth.key,
            algorithm=_algorithm(auth.key),
            headers={"kid": auth.kid},
        )

    @staticmethod
    def _public_jwk(key: PrivateSigningKey) -> dict[str, object]:
        _algorithm(key)
        if isinstance(key, rsa.RSAPrivateKey):
            encoded = RSAAlgorithm.to_jwk(key.public_key())
        else:
            encoded = ECAlgorithm.to_jwk(key.public_key())
        return dict(json.loads(encoded))

    def _dpop_proof(
        self,
        key: PrivateSigningKey,
        now: int,
        nonce: str,
        target: dict[str, str] | None = None,
    ) -> str:
        claims = {
            "htm": "POST",
            "htu": normalized_target(self._metadata.token_endpoint),
            "iat": now,
            "jti": str(uuid4()),
            **(target or {}),
        }
        return jwt.encode(
            {**claims, **({"nonce": nonce} if nonce else {})},
            key,
            algorithm=_algorithm(key),
            headers={"typ": "dpop+jwt", "jwk": self._dpop_jwk},
        )


def token_body(response: FetchResponse) -> dict[str, object]:
    """Decode a bounded token response without reflecting server-controlled values."""
    if len(response.body) > DEFAULT_MAX_BYTES:
        raise IsisError(reason="invalid_response", detail="the token response exceeds its limit")
    try:
        decoded = loads_strict(response.body)
    except ValueError as error:
        raise IsisError(
            reason="invalid_response", detail="the token response is not JSON"
        ) from error
    if not isinstance(decoded, dict):
        raise IsisError(reason="invalid_response", detail="the token response is not an object")
    return decoded
