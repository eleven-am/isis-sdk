"""Compact JWS handling: strict parsing, header checks and RS256 signature verification."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from isis_sdk._json import loads_strict
from isis_sdk.errors import DisallowedAlgorithmError, MalformedError, WrongTypeError

ALGORITHM_RS256 = "RS256"
SEGMENT_COUNT = 3
BASE64_BLOCK = 4
SEGMENT_PATTERN = re.compile(r"[A-Za-z0-9_-]*")
LINE_BREAKS = str.maketrans("", "", "\r\n")


@dataclass(frozen=True, slots=True)
class ParsedJWS:
    """A compact JWS split into its decoded parts.

    ``signing_input`` is the ASCII ``header.payload`` the signature covers.
    """

    header: dict[str, Any]
    algorithm: str
    key_id: str | None
    token_type: str | None
    signing_input: bytes
    signature: bytes
    payload: bytes


def encode_segment(raw: bytes) -> str:
    """Encode ``raw`` as unpadded base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_segment(text: str) -> bytes:
    """Decode strict unpadded base64url: only the URL-safe alphabet, no padding.

    Raises ``MalformedError`` for anything else.
    """
    if not SEGMENT_PATTERN.fullmatch(text) or len(text) % BASE64_BLOCK == 1:
        raise MalformedError(detail="a token segment is not unpadded base64url")
    padded = text + "=" * (-len(text) % BASE64_BLOCK)
    try:
        return base64.urlsafe_b64decode(padded)
    except binascii.Error as exc:
        raise MalformedError(detail="a token segment is not base64url") from exc


def without_line_breaks(text: str) -> str:
    """Return ``text`` without CR and LF, which Go's base64 decoders skip."""
    return text.translate(LINE_BREAKS)


def decode_member(text: str) -> bytes:
    """Decode a base64url member of a JWK as `decode_segment` does, skipping CR and LF as Go does.

    Raises ``MalformedError`` for anything else.
    """
    return decode_segment(without_line_breaks(text))


def _parse_header(encoded: str) -> dict[str, Any]:
    try:
        header = loads_strict(decode_segment(encoded))
    except ValueError as exc:
        raise MalformedError(detail=f"the token header is unreadable: {exc}") from exc
    if not isinstance(header, dict):
        raise MalformedError(detail="the token header is not a JSON object")
    return header


def _optional_string(header: dict[str, Any], name: str) -> str | None:
    value = header.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise MalformedError(detail=f"the {name} header is not a string")
    return value


def parse_compact(raw: str, algorithms: tuple[str, ...]) -> ParsedJWS:
    """Split and decode ``raw``, checking the algorithm against ``algorithms``.

    Raises ``MalformedError`` for a wrong segment count or alphabet, a header that is not a JSON
    object, or a non-string ``kid``; ``DisallowedAlgorithmError`` when ``alg`` is not a
    string in ``algorithms``. A ``crit`` member is not refused here: no key verifies such a token,
    so it fails at signature verification.
    """
    segments = raw.split(".")
    if len(segments) != SEGMENT_COUNT:
        raise MalformedError(detail="a compact token has three segments")
    encoded_header, encoded_payload, encoded_signature = segments
    header = _parse_header(encoded_header)
    payload = decode_segment(encoded_payload)
    signature = decode_segment(encoded_signature)
    key_id = _optional_string(header, "kid") or None
    declared_type = header.get("typ")
    token_type = declared_type if isinstance(declared_type, str) else None
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in algorithms:
        raise DisallowedAlgorithmError(
            detail=f"the signing algorithm {algorithm!r} is not accepted"
        )
    return ParsedJWS(
        header=header,
        algorithm=algorithm,
        key_id=key_id,
        token_type=token_type,
        signing_input=f"{encoded_header}.{encoded_payload}".encode("ascii"),
        signature=signature,
        payload=payload,
    )


def require_type(parsed: ParsedJWS, token_type: str) -> None:
    """Check that the ``typ`` header equals ``token_type`` exactly.

    Raises ``WrongTypeError`` otherwise.
    """
    if parsed.token_type != token_type:
        raise WrongTypeError(detail=f"expected {token_type}")


def signature_matches(key: RSAPublicKey, parsed: ParsedJWS) -> bool:
    """Report whether ``key`` verifies the RS256 signature of ``parsed``.

    A token with a ``crit`` header is never verified.
    """
    if "crit" in parsed.header:
        return False
    try:
        key.verify(parsed.signature, parsed.signing_input, PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True
