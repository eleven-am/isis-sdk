"""The issuer's JWKS document: parsing every key and loading it over HTTP."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from isis_sdk._json import loads_strict
from isis_sdk._jwkcerts import check_certificates
from isis_sdk._jws import decode_segment
from isis_sdk.errors import KeysUnavailableError, MalformedError
from isis_sdk.fetch import HTTP_OK, Fetcher, FetchResponse, try_fetch

KEY_TYPE_RSA = "RSA"
KEY_TYPE_EC = "EC"
KEY_TYPE_OKP = "OKP"
KEY_TYPE_OCT = "oct"
CURVE_ED25519 = "Ed25519"
MIN_RSA_BITS = 1024
MAX_RSA_BITS = 4096
_BITS_PER_BYTE = 8
CURVES: dict[str, type[ec.EllipticCurve]] = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}


@dataclass(frozen=True, slots=True)
class SigningKey:
    """One key of a JWKS: its id, its optional ``alg`` and, when it can verify RS256, its RSA key.

    ``public_key`` is None for a well-formed key that can never verify an RS256 signature: a
    non-RSA key, or an RSA key under 1024 bits. Such a key is still a candidate by its ``kid``, and
    still counts towards the one-key rule for tokens without a ``kid``.
    """

    key_id: str | None
    algorithm: str | None
    public_key: RSAPublicKey | None


def _bytes(encoded: Any) -> bytes:
    if not isinstance(encoded, str):
        raise ValueError("a key member is not a string")
    try:
        return decode_segment(encoded)
    except MalformedError as exc:
        raise ValueError("a key member is not unpadded base64url") from exc


def _number(member: dict[str, Any], name: str) -> int:
    return int.from_bytes(_bytes(member.get(name)), "big")


def _optional_text(member: dict[str, Any], name: str) -> str | None:
    value = member.get(name)
    if value is None or isinstance(value, str):
        return value
    raise ValueError(f"{name} is not a string")


def _rsa_key(member: dict[str, Any]) -> RSAPublicKey:
    modulus = _number(member, "n")
    if modulus.bit_length() > MAX_RSA_BITS:
        raise ValueError(f"an RSA modulus of {modulus.bit_length()} bits is too large")
    return RSAPublicNumbers(_number(member, "e"), modulus).public_key()


def _ec_key(member: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    curve = CURVES.get(str(member.get("crv")))
    if curve is None:
        raise ValueError("an EC key has an unknown curve")
    size = (curve().key_size + _BITS_PER_BYTE - 1) // _BITS_PER_BYTE
    for name in ("x", "y"):
        if len(_bytes(member.get(name))) != size:
            raise ValueError(f"an EC coordinate {name} is not {size} bytes long")
    return ec.EllipticCurvePublicNumbers(
        _number(member, "x"), _number(member, "y"), curve()
    ).public_key()


def _public_key(member: dict[str, Any], key_type: Any) -> Any:
    if key_type == KEY_TYPE_RSA:
        return _rsa_key(member)
    if key_type == KEY_TYPE_EC:
        return _ec_key(member)
    if key_type == KEY_TYPE_OKP:
        if member.get("crv") != CURVE_ED25519:
            raise ValueError("an OKP key has an unsupported curve")
        return Ed25519PublicKey.from_public_bytes(_bytes(member.get("x")))
    if key_type == KEY_TYPE_OCT:
        _bytes(member.get("k"))
        return None
    raise ValueError(f"unknown key type {key_type!r}")


def _parse_key(member: Any) -> SigningKey:
    if not isinstance(member, dict):
        raise ValueError("a key is not a JSON object")
    public_key = _public_key(member, member.get("kty"))
    check_certificates(member, public_key)
    verifies = isinstance(public_key, RSAPublicKey) and public_key.key_size >= MIN_RSA_BITS
    return SigningKey(
        key_id=_optional_text(member, "kid"),
        algorithm=_optional_text(member, "alg") or None,
        public_key=public_key if verifies else None,
    )


def parse_jwks(body: bytes) -> tuple[SigningKey, ...]:
    """Parse a JWKS document into its keys.

    Every key must parse, whatever its type: one that does not refuses the whole set. Raises
    ``KeysUnavailableError`` for bad JSON, an empty set, or any key that cannot be parsed.
    """
    try:
        document = loads_strict(body)
        members = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(members, list):
            raise ValueError("the key set has no keys member")
        keys = tuple(_parse_key(member) for member in members)
    except ValueError as exc:
        raise KeysUnavailableError(detail=f"key set unreadable: {exc}") from exc
    if not keys:
        raise KeysUnavailableError(detail="key set holds no key")
    return keys


def keys_from_outcome(outcome: FetchResponse | OSError) -> tuple[SigningKey, ...]:
    """Turn the outcome of downloading the key set into its keys.

    Raises ``KeysUnavailableError`` when the download failed, answered anything but 200, was over
    the size limit, or holds an unusable key set.
    """
    if isinstance(outcome, OSError):
        raise KeysUnavailableError(detail=f"key set unreachable: {outcome}")
    if outcome.status != HTTP_OK:
        raise KeysUnavailableError(detail=f"key set endpoint answered {outcome.status}")
    return parse_jwks(outcome.body)


def load_keys(fetcher: Fetcher, uri: str) -> tuple[SigningKey, ...] | KeysUnavailableError:
    """Download and parse the key set at ``uri``; the failure is returned, not raised."""
    try:
        return keys_from_outcome(try_fetch(fetcher, uri))
    except KeysUnavailableError as error:
        return error
