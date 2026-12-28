"""Token payload decoding: strict and lenient claim members, and the `Caller` built from them."""

from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, NamedTuple

from isis_sdk.caller import Caller, Credential, Person, Service, SubjectKind
from isis_sdk.errors import MalformedError

_SPACE_CODES = (
    0x09,
    0x0A,
    0x0B,
    0x0C,
    0x0D,
    0x20,
    0x85,
    0xA0,
    0x1680,
    *range(0x2000, 0x200B),
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)
SPACE_CHARACTERS = "".join(chr(code) for code in _SPACE_CODES)
_SPACE_RUN = re.compile("[" + re.escape(SPACE_CHARACTERS) + "]+")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MIN_CREDENTIAL_EXPIRY = -62135596800
_MAX_CREDENTIAL_EXPIRY = 253402300799
_ID_TOKEN_MEMBERS = ("nonce", "at_hash", "c_hash")
_TRUE_FLAGS = (True, "true")
_FALSE_FLAGS = (False, "false", None)


def split_fields(text: str) -> tuple[str, ...]:
    """Split ``text`` on runs of the white space Go's ``unicode.IsSpace`` recognises.

    Python's ``str.split`` also splits on U+001C to U+001F, which the isis contract does not.
    """
    return tuple(field for field in _SPACE_RUN.split(text) if field)


def trim_space(text: str) -> str:
    """Remove the white space of `split_fields` from both ends of ``text``."""
    return text.strip(SPACE_CHARACTERS)


@dataclass(frozen=True)
class DecodedClaims:
    """The members of a verified payload after type checking.

    ``payload`` is the payload as received. ``htm`` and ``htu`` are None when absent or null.
    ``thumbprint`` is ``cnf.jkt``, "" when the token is not sender-constrained.
    ``carries_id_token_claims`` is True when ``nonce``, ``at_hash`` or ``c_hash`` is present.
    ``exp`` and ``auth_time`` are whole seconds since the epoch, 0 when absent. ``groups`` and
    ``groups_stated`` follow rule D5. The remaining members are the strict and lenient text
    claims, "" when absent, and ``actor`` is ``act.sub``.
    """

    payload: dict[str, Any]
    jti: str
    htm: str | None
    htu: str | None
    exp: int
    thumbprint: str
    carries_id_token_claims: bool
    subject: str = ""
    credential: str = ""
    client_id: str = ""
    subject_type: str = ""
    service_name: str = ""
    service_slug: str = ""
    owner_id: str = ""
    acr: str = ""
    actor: str = ""
    auth_time: int = 0
    groups: tuple[str, ...] = ()
    groups_stated: bool = False
    person: Person = field(default_factory=Person)


class _Groups(NamedTuple):
    names: tuple[str, ...]
    stated: bool


def decode_claims(payload: dict[str, Any]) -> DecodedClaims:
    """Type-check the members of ``payload`` (rules D1 to D6).

    Raises ``MalformedError`` for a member of the wrong type.
    """
    groups = _groups(payload)
    return DecodedClaims(
        payload=payload,
        jti=_text(payload, "jti"),
        htm=_optional_text(payload, "htm"),
        htu=_optional_text(payload, "htu"),
        exp=_whole_seconds(payload, "exp"),
        thumbprint=_thumbprint(payload),
        carries_id_token_claims=any(name in payload for name in _ID_TOKEN_MEMBERS),
        subject=_text(payload, "sub"),
        credential=_text(payload, "credential"),
        client_id=_text(payload, "client_id"),
        subject_type=_text(payload, "subject_type"),
        service_name=_text(payload, "service_name"),
        service_slug=_text(payload, "service_slug"),
        owner_id=_text(payload, "owner_id"),
        acr=_text(payload, "acr"),
        actor=_actor(payload),
        auth_time=_whole_seconds(payload, "auth_time"),
        groups=groups.names,
        groups_stated=groups.stated,
        person=_person(payload),
    )


def caller_from(decoded: DecodedClaims, fallback: Credential | None) -> Caller:
    """Build the `Caller` of ``decoded`` (rules C1 to C7).

    ``fallback`` is the credential assumed when the token has none; None makes it required.
    Raises ``MalformedError`` for a missing or invalid subject, subject type, credential, scope,
    amr or credential expiry.
    """
    kind = _kind(decoded.subject_type)
    credential = _credential(decoded.credential, fallback)
    if decoded.subject == "":
        raise MalformedError("sub is required")
    payload = decoded.payload
    scopes = _scopes(payload)
    amr = _methods(payload)
    credential_expires = _credential_expires(payload)
    is_service = kind is SubjectKind.SERVICE
    return Caller(
        subject=decoded.subject,
        kind=kind,
        credential=credential,
        client_id=decoded.client_id,
        scopes=scopes,
        groups=decoded.groups,
        groups_stated=decoded.groups_stated,
        person=None if is_service or decoded.person == Person() else decoded.person,
        service=_service(decoded) if is_service else None,
        actor=decoded.actor,
        token_id=decoded.jti,
        expires=_instant(decoded.exp) if decoded.exp else None,
        credential_expires=credential_expires,
        auth_time=_instant(decoded.auth_time) if decoded.auth_time else None,
        acr=decoded.acr,
        amr=amr,
        claims=MappingProxyType(copy.deepcopy(payload)),
    )


def _service(decoded: DecodedClaims) -> Service:
    return Service(name=decoded.service_name, slug=decoded.service_slug, owner_id=decoded.owner_id)


def _kind(value: str) -> SubjectKind:
    if value == "":
        raise MalformedError("subject_type is required")
    try:
        return SubjectKind(value)
    except ValueError:
        raise MalformedError(f"unknown subject_type {value!r}") from None


def _credential(value: str, fallback: Credential | None) -> Credential:
    if value == "":
        if fallback is None:
            raise MalformedError("credential is required")
        return fallback
    try:
        return Credential(value)
    except ValueError:
        raise MalformedError(f"unknown credential {value!r}") from None


def _instant(seconds: int) -> datetime:
    try:
        return _EPOCH + timedelta(seconds=seconds)
    except OverflowError:
        raise MalformedError("a time claim is out of range") from None


def _text(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise MalformedError(f"{name} must be a string")
    return value


def _lenient_text(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    return value if isinstance(value, str) else ""


def _optional_text(payload: dict[str, Any], name: str) -> str | None:
    value = payload.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise MalformedError(f"{name} must be a string")
    return value


def _person(payload: dict[str, Any]) -> Person:
    return Person(
        email=_lenient_text(payload, "email"),
        email_verified=_flag(payload, "email_verified"),
        name=_lenient_text(payload, "name"),
        given_name=_lenient_text(payload, "given_name"),
        family_name=_lenient_text(payload, "family_name"),
        picture=_lenient_text(payload, "picture"),
    )


def _flag(payload: dict[str, Any], name: str) -> bool:
    value = payload.get(name)
    if isinstance(value, bool | str | None):
        if value in _TRUE_FLAGS:
            return True
        if value in _FALSE_FLAGS:
            return False
    raise MalformedError(f"{name} must be a boolean")


def _actor(payload: dict[str, Any]) -> str:
    actor = payload.get("act")
    if actor is None:
        return ""
    if not isinstance(actor, dict):
        raise MalformedError("act must be an object")
    return _text(actor, "sub")


def _thumbprint(payload: dict[str, Any]) -> str:
    confirmation = payload.get("cnf")
    if confirmation is None:
        return ""
    if not isinstance(confirmation, dict):
        raise MalformedError("cnf must be an object")
    thumbprint = _text(confirmation, "jkt")
    if thumbprint == "":
        raise MalformedError("cnf must carry a jkt")
    return thumbprint


def _string_list(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(member, str) for member in value):
        raise MalformedError(f"{name} is not a list of strings")
    return tuple(value)


def _groups(payload: dict[str, Any]) -> _Groups:
    value = payload.get("groups")
    if value is None:
        return _Groups((), False)
    return _Groups(_string_list(value, "groups"), True)


def _methods(payload: dict[str, Any]) -> tuple[str, ...] | None:
    value = payload.get("amr")
    if value is None:
        return None
    return _string_list(value, "amr")


def _scopes(payload: dict[str, Any]) -> tuple[str, ...]:
    value = payload.get("scope")
    if value is None:
        return ()
    if not isinstance(value, str):
        raise MalformedError("scope must be a string")
    return split_fields(value)


def _truncated(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise MalformedError(f"{name} must be a number")
    if not math.isfinite(value):
        raise MalformedError(f"{name} must be a finite number")
    return int(value)


def _whole_seconds(payload: dict[str, Any], name: str) -> int:
    if name not in payload:
        return 0
    return _truncated(payload[name], name)


def _credential_expires(payload: dict[str, Any]) -> datetime | None:
    if "credential_exp" not in payload:
        return None
    seconds = _truncated(payload["credential_exp"], "credential_exp")
    if not _MIN_CREDENTIAL_EXPIRY <= seconds <= _MAX_CREDENTIAL_EXPIRY:
        raise MalformedError("credential_exp is out of range")
    return _instant(seconds) if seconds else None
