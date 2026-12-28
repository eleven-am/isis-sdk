"""The token verifier shared by the gate and resource roles."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from isis_sdk._effects import HeldKeys, RefetchKeys, Steps
from isis_sdk._jws import ParsedJWS, parse_compact, require_type
from isis_sdk._keys import KeySnapshot
from isis_sdk._registered import (
    Expectation,
    RegisteredClaims,
    check_registered,
    parse_payload,
    registered_claims,
)
from isis_sdk.errors import SignatureError

TYPE_ASSERTION = "isis-assertion+jwt"
TYPE_ACCESS_TOKEN = "at+jwt"  # noqa: S105 - a token type name, not a credential


@dataclass(frozen=True)
class VerifierContext:
    """What a verifier needs from its issuer.

    The trusted issuer URL, the accepted algorithms, the clock tolerance and the clock.
    """

    issuer_url: str
    algorithms: tuple[str, ...]
    leeway: timedelta
    clock: Callable[[], datetime]


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    """A verified token: its payload and the registered claims read from it."""

    payload: dict[str, Any]
    claims: RegisteredClaims


def verify_token(
    ctx: VerifierContext, raw: str, audience: str, token_type: str
) -> Steps[VerifiedToken]:
    """Verify a compact JWT of ``token_type`` issued for ``audience`` and return what it says.

    A generator of effects (see `isis_sdk._effects`). Raises ``MalformedError``,
    ``DisallowedAlgorithmError``, ``WrongTypeError``, ``SignatureError``, ``TokenIssuerError``,
    ``AudienceError``, ``ExpiredError`` or ``NotYetValidError``, and ``KeysUnavailableError`` when
    keys cannot be loaded.
    """
    parsed = parse_compact(raw, ctx.algorithms)
    require_type(parsed, token_type)
    payload = parse_payload((yield from _verified_payload(parsed)))
    expected = Expectation(issuer_url=ctx.issuer_url, audience=audience, leeway=ctx.leeway)
    claims = registered_claims(payload)
    check_registered(claims, expected, ctx.clock())
    return VerifiedToken(payload=payload, claims=claims)


def _verified_payload(parsed: ParsedJWS) -> Steps[bytes]:
    held: KeySnapshot = yield HeldKeys()
    try:
        return held.verify(parsed)
    except SignatureError:
        refetched: KeySnapshot = yield RefetchKeys(held.version)
        if refetched.version == held.version:
            raise
        return refetched.verify(parsed)
