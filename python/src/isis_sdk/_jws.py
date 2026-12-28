"""Compact JWS handling: strict parsing, header checks and RS256 signature verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

ALGORITHM_RS256 = "RS256"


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


def parse_compact(raw: str, algorithms: tuple[str, ...]) -> ParsedJWS:
    """Split and decode ``raw``, checking the algorithm against ``algorithms``.

    Raises ``MalformedError`` for a wrong segment count or alphabet, a header that is not a JSON
    object, a non-string ``kid``, or a ``crit`` member; ``DisallowedAlgorithmError`` when ``alg``
    is not a string in ``algorithms``.
    """
    raise NotImplementedError


def require_type(parsed: ParsedJWS, token_type: str) -> None:
    """Check that the ``typ`` header equals ``token_type`` exactly.

    Raises ``WrongTypeError`` otherwise.
    """
    raise NotImplementedError


def signature_matches(key: RSAPublicKey, parsed: ParsedJWS) -> bool:
    """Report whether ``key`` verifies the RS256 signature of ``parsed``."""
    raise NotImplementedError
