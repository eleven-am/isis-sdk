"""RSA signing keys for the fake issuer: key generation, JWK export and token signing."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


class Signer:
    """An RSA key pair identified by ``key_id``, able to sign tokens with RS256."""

    key_id: str
    private_key: RSAPrivateKey

    def __init__(self, key_id: str) -> None:
        """Generate a new key pair named ``key_id``."""
        raise NotImplementedError

    def jwk(self) -> dict[str, Any]:
        """Return the public key as a JWK (``kty``, ``use``, ``alg``, ``kid``, ``n``, ``e``)."""
        raise NotImplementedError

    def sign(
        self, token_type: str | None, claims: Mapping[str, Any], *, key_id: str | None = None
    ) -> str:
        """Return a compact JWT of ``claims`` signed with RS256.

        ``token_type`` is the ``typ`` header, omitted when None. ``key_id`` overrides the ``kid``
        header; the default is this signer's own.
        """
        raise NotImplementedError
