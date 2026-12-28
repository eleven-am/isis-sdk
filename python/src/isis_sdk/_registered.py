"""Registered claims (iss, aud, exp, nbf, iat): payload parsing and time and audience checks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any


@dataclass(frozen=True, slots=True)
class RegisteredClaims:
    """The registered claims of a payload, as numbers truncated toward zero.

    ``expires_at`` and ``issued_at`` are required; ``not_before`` is None when absent.
    """

    issuer: str | None
    audience: tuple[str, ...]
    expires_at: int
    not_before: int | None
    issued_at: int


def parse_payload(payload: bytes) -> dict[str, Any]:
    """Parse ``payload`` as a JSON object, refusing NaN and Infinity.

    Raises ``MalformedError`` for bad UTF-8, bad JSON or a value that is not an object.
    """
    raise NotImplementedError


def registered_claims(payload: dict[str, Any]) -> RegisteredClaims:
    """Extract and type-check the registered claims of ``payload``.

    Raises ``MalformedError`` for a wrongly typed claim, a null ``aud``, or a missing or null
    ``exp`` or ``iat``.
    """
    raise NotImplementedError


def check_registered(
    claims: RegisteredClaims,
    *,
    issuer_url: str,
    audience: str,
    now: datetime,
    leeway: timedelta,
) -> None:
    """Check issuer, audience, not-before, expiry and issued-at, in that order.

    Raises ``TokenIssuerError``, ``AudienceError``, ``ExpiredError`` or ``NotYetValidError``.
    """
    raise NotImplementedError


def refused_from(expires_at: int, leeway: timedelta) -> datetime:
    """Return the instant from which a token expiring at ``expires_at`` is refused.

    That is ``expires_at`` plus ``leeway`` plus one microsecond, in UTC.
    """
    raise NotImplementedError
