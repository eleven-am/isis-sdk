"""The certificate members of a JWK (``x5c``, ``x5t``, ``x5t#S256``), checked as go-jose does."""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from isis_sdk._jws import decode_member, without_line_breaks
from isis_sdk.errors import MalformedError

MEMBER_CHAIN = "x5c"
MEMBER_SHA1 = "x5t"
MEMBER_SHA256 = "x5t#S256"
HEX_DIGITS_PER_BYTE = 2
THUMBPRINTS = (
    (MEMBER_SHA1, hashlib.sha1),
    (MEMBER_SHA256, hashlib.sha256),
)


def check_certificates(member: dict[str, Any], public_key: Any) -> None:
    """Check the certificate members of the JWK ``member`` against its parsed ``public_key``.

    ``public_key`` is None for a key with no public key to compare, which cannot carry a chain.
    Every thumbprint that is present must be well formed. When a chain is present its first
    certificate must hold ``public_key`` and match the thumbprints. Raises ``ValueError``
    otherwise.
    """
    chain = _chain(member.get(MEMBER_CHAIN))
    expected = [(name, digest, _thumbprint(member, name, digest)) for name, digest in THUMBPRINTS]
    if not chain:
        return
    if public_key is None:
        raise ValueError("a key without a public key to compare cannot carry an x5c chain")
    if chain[0].public_key() != public_key:
        raise ValueError("the public key and the x5c leaf certificate do not match")
    leaf = chain[0].public_bytes(serialization.Encoding.DER)
    for name, digest, thumbprint in expected:
        if thumbprint and digest(leaf).digest() != thumbprint:
            raise ValueError(f"the x5c leaf certificate does not match {name}")


def _chain(encoded: Any) -> list[x509.Certificate]:
    if encoded is None:
        return []
    if not isinstance(encoded, list) or not all(isinstance(item, str) for item in encoded):
        raise ValueError("x5c is not a list of strings")
    try:
        return [
            x509.load_der_x509_certificate(
                base64.b64decode(without_line_breaks(item), validate=True)
            )
            for item in encoded
        ]
    except (binascii.Error, ValueError) as exc:
        raise ValueError("x5c holds a certificate that does not parse") from exc


def _thumbprint(member: dict[str, Any], name: str, digest: Callable[[bytes], Any]) -> bytes:
    encoded = member.get(name)
    if encoded is None:
        return b""
    if not isinstance(encoded, str):
        raise ValueError(f"{name} is not a string")
    try:
        raw = decode_member(encoded)
    except MalformedError as exc:
        raise ValueError(f"{name} is not unpadded base64url") from exc
    size = digest(b"").digest_size
    if len(raw) == HEX_DIGITS_PER_BYTE * size:
        try:
            raw = bytes.fromhex(raw.decode("ascii"))
        except ValueError as exc:
            raise ValueError(f"{name} is not valid hex") from exc
    if raw and len(raw) != size:
        raise ValueError(f"{name} is of incorrect size")
    return raw
