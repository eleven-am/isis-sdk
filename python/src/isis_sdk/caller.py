"""The verified caller: who is acting, through which credential, with which grants."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from urllib.parse import urlencode

from isis_sdk._target import canonical_origin, has_userinfo


class SubjectKind(StrEnum):
    """Whether the subject is a person or a service account."""

    USER = "user"
    SERVICE = "service"


class Credential(StrEnum):
    """How the caller authenticated to isis."""

    SESSION = "session"
    USER_KEY = "user_key"
    OAUTH = "oauth"


@dataclass(frozen=True, slots=True)
class Person:
    """Profile claims of a user; every field is empty or False when the token omits it."""

    email: str = ""
    email_verified: bool = False
    name: str = ""
    given_name: str = ""
    family_name: str = ""
    picture: str = ""


@dataclass(frozen=True, slots=True)
class Service:
    """Identity of a service account."""

    name: str = ""
    slug: str = ""
    owner_id: str = ""


def _empty_claims() -> Mapping[str, Any]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True, kw_only=True)
class Caller:
    """A verified caller, built only from a token that passed every check.

    ``claims`` is the token payload as received and is excluded from equality and hashing.
    ``scopes`` are kept verbatim, including budget scopes, and never interpreted.
    """

    subject: str
    kind: SubjectKind
    credential: Credential
    client_id: str = ""
    scopes: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    groups_stated: bool = False
    person: Person | None = None
    service: Service | None = None
    actor: str = ""
    token_id: str = ""
    expires: datetime | None = None
    credential_expires: datetime | None = None
    passkey_confirmed_at: datetime | None = None
    _confirmation_issuer: str = field(default="", repr=False, compare=False)
    auth_time: datetime | None = None
    acr: str = ""
    amr: tuple[str, ...] | None = None
    _isis_gate_verified: bool = field(default=False, init=False, repr=False, compare=False)
    claims: Mapping[str, Any] = field(
        default_factory=_empty_claims, repr=False, hash=False, compare=False
    )

    def has_scope(self, scope: str) -> bool:
        """Report whether ``scope`` is among the caller's scopes (exact match)."""
        return scope in self.scopes

    def has_group(self, name: str) -> bool:
        """Report whether ``name`` is among the caller's groups (exact match)."""
        return name in self.groups

    def confirmed_within(self, window: timedelta, now: datetime) -> bool:
        """Whether the verified gate passkey confirmation is younger than window at now."""
        if (
            not self._confirmation_issuer
            or self.passkey_confirmed_at is None
            or window <= timedelta()
        ):
            return False
        return -timedelta(seconds=60) <= now - self.passkey_confirmed_at < window

    def confirm_url(self, return_to: str | None = None) -> str | None:
        """Build the Isis confirmation page URL. Assistant callers ignore return_to."""
        if not self._confirmation_issuer:
            return None
        screen = self._confirmation_issuer + "/confirm?"
        if self.credential == Credential.OAUTH:
            local = "/?" + urlencode({"confirm_for_assistant": self.client_id})
            return screen + urlencode({"return": local})
        target = str(self.claims.get("htu", ""))
        origin = canonical_origin(target)
        if not origin or has_userinfo(target):
            return None
        back = return_to or origin + "/"
        if back.startswith("/") and not back.startswith("//"):
            back = origin + back
        local = "/?" + urlencode(
            {"confirm_for_app": self.claims["confirmation_app_id"], "return": back}
        )
        return screen + urlencode({"passkey": "true", "return": local})


def gate_confirmation(caller: Caller) -> Caller:
    """Attach confirmation metadata from the verified Isis gate path."""
    if caller.kind != SubjectKind.USER:
        return caller
    kind = caller.claims.get("confirmation_kind")
    app_id = caller.claims.get("confirmation_app_id")
    assistant = kind == "assistant" and caller.credential == Credential.OAUTH and caller.client_id
    browser = (
        kind == "session"
        and caller.credential == Credential.SESSION
        and isinstance(app_id, str)
        and app_id
    )
    issuer = caller.claims.get("iss")
    if not (assistant or browser) or not isinstance(issuer, str):
        return caller
    seconds = caller.claims.get("passkey_confirmed_at")
    at = None
    if (
        isinstance(seconds, (int, float))
        and not isinstance(seconds, bool)
        and 0 < seconds <= 253402300799
        and seconds % 1 == 0
    ):
        at = datetime.fromtimestamp(seconds, UTC)
    return replace(caller, passkey_confirmed_at=at, _confirmation_issuer=issuer)
