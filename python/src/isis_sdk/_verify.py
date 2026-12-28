"""The token verifier shared by the gate and resource roles."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from isis_sdk._effects import HeldKeys, RefetchKeys, Steps
from isis_sdk._jws import ParsedJWS, parse_compact, require_type
from isis_sdk._keys import KeySnapshot
from isis_sdk._registered import check_registered, parse_payload, registered_claims
from isis_sdk._registered import refused_from as registered_refused_from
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


def verify_token(
    ctx: VerifierContext, raw: str, audience: str, token_type: str
) -> Steps[dict[str, Any]]:
    """Verify a compact JWT of ``token_type`` issued for ``audience`` and return its payload.

    A generator of effects (see `isis_sdk._effects`). Raises ``MalformedError``,
    ``DisallowedAlgorithmError``, ``WrongTypeError``, ``SignatureError``, ``TokenIssuerError``,
    ``AudienceError``, ``ExpiredError`` or ``NotYetValidError``, and ``KeysUnavailableError`` when
    keys cannot be loaded.
    """
    parsed = parse_compact(raw, ctx.algorithms)
    require_type(parsed, token_type)
    payload = parse_payload((yield from _verified_payload(parsed)))
    check_registered(
        registered_claims(payload),
        issuer_url=ctx.issuer_url,
        audience=audience,
        now=ctx.clock(),
        leeway=ctx.leeway,
    )
    return payload


def _verified_payload(parsed: ParsedJWS) -> Steps[bytes]:
    held: KeySnapshot = yield HeldKeys()
    try:
        return held.verify(parsed)
    except SignatureError:
        refetched: KeySnapshot = yield RefetchKeys(held.version)
        if refetched.version == held.version:
            raise
        return refetched.verify(parsed)


def refused_from(ctx: VerifierContext, expires_at: int) -> datetime:
    """Return the instant from which a token expiring at ``expires_at`` is refused."""
    return registered_refused_from(expires_at, ctx.leeway)
