"""RSA signing keys for the fake issuer: key generation, JWK export and token signing."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from isis_sdk._jws import ALGORITHM_RS256, encode_segment

KEY_SIZE_BITS = 2048
PUBLIC_EXPONENT = 65537


def _encode_integer(number: int) -> str:
    return encode_segment(number.to_bytes((number.bit_length() + 7) // 8, "big"))


class Signer:
    """An RSA key pair identified by ``key_id``, able to sign tokens with RS256."""

    key_id: str
    private_key: RSAPrivateKey

    def __init__(self, key_id: str) -> None:
        """Generate a new key pair named ``key_id``."""
        self.key_id = key_id
        self.private_key = rsa.generate_private_key(PUBLIC_EXPONENT, KEY_SIZE_BITS)

    def jwk(self) -> dict[str, Any]:
        """Return the public key as a JWK (``kty``, ``use``, ``alg``, ``kid``, ``n``, ``e``)."""
        numbers = self.private_key.public_key().public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": ALGORITHM_RS256,
            "kid": self.key_id,
            "n": _encode_integer(numbers.n),
            "e": _encode_integer(numbers.e),
        }

    def sign(
        self, token_type: str | None, claims: Mapping[str, Any], *, key_id: str | None = None
    ) -> str:
        """Return a compact JWT of ``claims`` signed with RS256.

        ``token_type`` is the ``typ`` header, omitted when None. ``key_id`` overrides the ``kid``
        header; the default is this signer's own.
        """
        headers: dict[str, Any] = {"kid": key_id or self.key_id, "typ": token_type}
        return jwt.encode(
            dict(claims), self.private_key, algorithm=ALGORITHM_RS256, headers=headers
        )
