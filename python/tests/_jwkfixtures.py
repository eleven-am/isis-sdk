"""Builders of EC and OKP key members and of a signing-key certificate, for key-set tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from _tokens import signer
from isis_sdk._jws import encode_segment


def ec_member(kid: str) -> dict[str, Any]:
    """A fresh P-256 public JWK named ``kid``."""
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": encode_segment(numbers.x.to_bytes(32, "big")),
        "y": encode_segment(numbers.y.to_bytes(32, "big")),
    }


def okp_member(kid: str) -> dict[str, Any]:
    """A fresh Ed25519 public JWK named ``kid``."""
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": encode_segment(raw)}


def certificate_of() -> bytes:
    """A DER self-signed certificate for the public key of the ``key-1`` test signer."""
    key = signer("key-1").private_key
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "isis")])
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(moment)
        .not_valid_after(moment + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)
