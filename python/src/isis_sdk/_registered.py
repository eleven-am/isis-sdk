"""Registered claims (iss, aud, exp, nbf, iat): payload parsing and time and audience checks."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from isis_sdk._json import loads_strict
from isis_sdk.errors import (
    AudienceError,
    ExpiredError,
    MalformedError,
    NotYetValidError,
    TokenIssuerError,
)

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)
MICROSECONDS_PER_SECOND = 1_000_000
NUMERIC_DATE_LIMIT = 2**62
LATEST_INSTANT = datetime.max.replace(tzinfo=UTC)
EARLIEST_INSTANT = datetime.min.replace(tzinfo=UTC)
LATEST_MICROSECONDS = (LATEST_INSTANT - EPOCH) // MICROSECOND
EARLIEST_MICROSECONDS = (EARLIEST_INSTANT - EPOCH) // MICROSECOND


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
    try:
        parsed = loads_strict(payload)
    except ValueError as exc:
        raise MalformedError(detail=f"the token payload is unreadable: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MalformedError(detail="the token payload is not a JSON object")
    return parsed


def _issuer_claim(payload: dict[str, Any]) -> str | None:
    value = payload.get("iss")
    if value is None or isinstance(value, str):
        return value
    raise MalformedError(detail="iss is not a string")


def _audience(payload: dict[str, Any]) -> tuple[str, ...]:
    if "aud" not in payload:
        return ()
    value = payload["aud"]
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(entry, str) for entry in value):
        return tuple(value)
    raise MalformedError(detail="aud is not a string or a list of strings")


def numeric_date(value: object, name: str) -> int:
    """Return the NumericDate ``value`` of claim ``name`` truncated toward zero.

    Raises ``MalformedError`` for a bool, a non-number, NaN or infinity, or a magnitude of 2^62 or
    more.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise MalformedError(detail=f"{name} is not a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise MalformedError(detail=f"{name} is not finite")
    if abs(value) >= NUMERIC_DATE_LIMIT:
        raise MalformedError(detail=f"{name} is out of range")
    return int(value)


def _optional_date(payload: dict[str, Any], name: str) -> int | None:
    value = payload.get(name)
    return None if value is None else numeric_date(value, name)


def registered_claims(payload: dict[str, Any]) -> RegisteredClaims:
    """Extract and type-check the registered claims of ``payload``.

    Raises ``MalformedError`` for a wrongly typed claim, a null ``aud``, or a missing or null
    ``exp`` or ``iat``.
    """
    expires_at = _optional_date(payload, "exp")
    issued_at = _optional_date(payload, "iat")
    if expires_at is None or issued_at is None:
        raise MalformedError(detail="exp and iat are required")
    return RegisteredClaims(
        issuer=_issuer_claim(payload),
        audience=_audience(payload),
        expires_at=expires_at,
        not_before=_optional_date(payload, "nbf"),
        issued_at=issued_at,
    )


@dataclass(frozen=True, slots=True)
class Expectation:
    """What a token must say: its issuer, its audience and the clock tolerance."""

    issuer_url: str
    audience: str
    leeway: timedelta


def check_registered(claims: RegisteredClaims, expected: Expectation, now: datetime) -> None:
    """Check issuer, audience, not-before, expiry and issued-at, in that order.

    Raises ``TokenIssuerError``, ``AudienceError``, ``ExpiredError`` or ``NotYetValidError``.
    """
    if claims.issuer != expected.issuer_url:
        raise TokenIssuerError(detail=f"the token was issued by {claims.issuer!r}")
    if expected.audience not in claims.audience:
        raise AudienceError(detail=f"the token is not for {expected.audience}")
    now_micros = (now - EPOCH) // MICROSECOND
    leeway_micros = expected.leeway // MICROSECOND
    if claims.not_before is not None and (
        now_micros + leeway_micros < claims.not_before * MICROSECONDS_PER_SECOND
    ):
        raise NotYetValidError(detail="the token is not valid yet")
    if now_micros - leeway_micros > claims.expires_at * MICROSECONDS_PER_SECOND:
        raise ExpiredError(detail="the token has expired")
    if now_micros + leeway_micros < claims.issued_at * MICROSECONDS_PER_SECOND:
        raise NotYetValidError(detail="the token was issued in the future")


def refused_from(expires_at: int, leeway: timedelta) -> datetime:
    """Return the instant from which a token expiring at ``expires_at`` is refused.

    That is ``expires_at`` plus ``leeway`` plus one microsecond, in UTC, limited to the range
    ``datetime`` can represent.
    """
    micros = expires_at * MICROSECONDS_PER_SECOND + leeway // MICROSECOND + 1
    if micros >= LATEST_MICROSECONDS:
        return LATEST_INSTANT
    if micros <= EARLIEST_MICROSECONDS:
        return EARLIEST_INSTANT
    return EPOCH + timedelta(microseconds=micros)
