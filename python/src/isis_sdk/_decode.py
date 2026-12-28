"""Token payload decoding: strict and lenient claim members, and the `Caller` built from them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from isis_sdk.caller import Caller, Credential


@dataclass(frozen=True)
class DecodedClaims:
    """The members of a verified payload after type checking.

    ``payload`` is the payload as received. ``htm`` and ``htu`` are None when absent or null.
    ``thumbprint`` is ``cnf.jkt``, "" when the token is not sender-constrained.
    ``carries_id_token_claims`` is True when ``nonce``, ``at_hash`` or ``c_hash`` is present.
    """

    payload: dict[str, Any]
    jti: str
    htm: str | None
    htu: str | None
    exp: int
    thumbprint: str
    carries_id_token_claims: bool


def decode_claims(payload: dict[str, Any]) -> DecodedClaims:
    """Type-check the members of ``payload`` (rules D1 to D6).

    Raises ``MalformedError`` for a member of the wrong type.
    """
    raise NotImplementedError


def caller_from(decoded: DecodedClaims, fallback: Credential | None) -> Caller:
    """Build the `Caller` of ``decoded`` (rules C1 to C7).

    ``fallback`` is the credential assumed when the token has none; None makes it required.
    Raises ``MalformedError`` for a missing or invalid subject, subject type, credential, scope,
    amr or credential expiry.
    """
    raise NotImplementedError
