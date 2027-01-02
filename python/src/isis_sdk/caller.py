"""The verified caller: who is acting, through which credential, with which grants."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any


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


@dataclass(frozen=True, slots=True, kw_only=True, weakref_slot=True)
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
    auth_time: datetime | None = None
    acr: str = ""
    amr: tuple[str, ...] | None = None
    claims: Mapping[str, Any] = field(
        default_factory=_empty_claims, repr=False, hash=False, compare=False
    )

    def has_scope(self, scope: str) -> bool:
        """Report whether ``scope`` is among the caller's scopes (exact match)."""
        return scope in self.scopes

    def has_group(self, name: str) -> bool:
        """Report whether ``name`` is among the caller's groups (exact match)."""
        return name in self.groups
