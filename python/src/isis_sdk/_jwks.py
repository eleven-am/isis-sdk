"""The issuer's JWKS document: parsing every key and loading it over HTTP."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from isis_sdk._json import JsonObject, loads_first_value
from isis_sdk._jwkcerts import check_certificates
from isis_sdk._jwkmembers import binary_member, check_members
from isis_sdk.errors import KeysUnavailableError
from isis_sdk.fetch import HTTP_OK, Fetcher, FetchResponse, try_fetch

KEY_TYPE_RSA = "RSA"
KEY_TYPE_EC = "EC"
KEY_TYPE_OKP = "OKP"
KEY_TYPE_OCT = "oct"
KEY_TYPE_AKP = "AKP"
CURVE_ED25519 = "Ed25519"
MIN_RSA_BITS = 1024
MAX_RSA_BITS = 4096
MIN_RSA_EXPONENT = 2
MAX_RSA_EXPONENT = (1 << 63) - 1
ML_DSA_PUBLIC_KEY_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
ED25519_LOW_ORDER_POINTS = frozenset(
    bytes.fromhex(point)
    for point in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)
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
    non-RSA key, an RSA key under 1024 bits, or an RSA key whose numbers go-jose holds but
    ``cryptography`` rejects. Such a key is still a candidate by its ``kid``, and still counts
    towards the one-key rule for tokens without a ``kid``.
    """

    key_id: str | None
    algorithm: str | None
    public_key: RSAPublicKey | None


def _number(member: dict[str, Any], name: str) -> int:
    return int.from_bytes(binary_member(member, name), "big")


def _optional_text(member: dict[str, Any], name: str) -> str | None:
    value = member.get(name)
    if value is None or isinstance(value, str):
        return value
    raise ValueError(f"{name} is not a string")


def _rsa_key(member: dict[str, Any]) -> RSAPublicKey | None:
    modulus = _number(member, "n")
    exponent = _number(member, "e")
    if modulus.bit_length() > MAX_RSA_BITS:
        raise ValueError(f"an RSA modulus of {modulus.bit_length()} bits is too large")
    if not MIN_RSA_EXPONENT <= exponent <= MAX_RSA_EXPONENT:
        raise ValueError("an RSA exponent is out of range")
    try:
        return RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        return None


def _ec_key(member: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    curve = CURVES.get(str(member.get("crv")))
    if curve is None:
        raise ValueError("an EC key has an unknown curve")
    size = (curve().key_size + _BITS_PER_BYTE - 1) // _BITS_PER_BYTE
    for name in ("x", "y"):
        if len(binary_member(member, name)) != size:
            raise ValueError(f"an EC coordinate {name} is not {size} bytes long")
    return ec.EllipticCurvePublicNumbers(
        _number(member, "x"), _number(member, "y"), curve()
    ).public_key()


def _ed25519_key(point: bytes) -> Ed25519PublicKey:
    if point in ED25519_LOW_ORDER_POINTS:
        raise ValueError("an Ed25519 key is a low-order point")
    return Ed25519PublicKey.from_public_bytes(point)


def _check_akp(member: dict[str, Any]) -> None:
    size = ML_DSA_PUBLIC_KEY_BYTES.get(str(member.get("alg")))
    if size is None:
        raise ValueError("an AKP key has no ML-DSA algorithm")
    if len(binary_member(member, "pub")) != size:
        raise ValueError("an AKP key has a public key of the wrong length")
    if member.get("priv") is not None:
        raise ValueError("a published key carries a private member")


def _public_key(member: dict[str, Any], key_type: Any) -> Any:
    if key_type == KEY_TYPE_RSA:
        return _rsa_key(member)
    if key_type == KEY_TYPE_EC:
        return _ec_key(member)
    if key_type == KEY_TYPE_OKP:
        if member.get("crv") != CURVE_ED25519:
            raise ValueError("an OKP key has an unsupported curve")
        return _ed25519_key(binary_member(member, "x"))
    if key_type == KEY_TYPE_OCT:
        binary_member(member, "k")
        return None
    if key_type == KEY_TYPE_AKP:
        _check_akp(member)
        return None
    raise ValueError(f"unknown key type {key_type!r}")


def _parse_key(member: Any) -> SigningKey:
    if not isinstance(member, JsonObject):
        raise ValueError("a key is not a JSON object")
    check_members(member)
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
        document = loads_first_value(body)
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
