"""The token verifier shared by the gate and resource roles."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from isis_sdk._effects import Steps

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
    raise NotImplementedError


def refused_from(ctx: VerifierContext, expires_at: int) -> datetime:
    """Return the instant from which a token expiring at ``expires_at`` is refused."""
    raise NotImplementedError
