"""Reading the shared conformance vectors and serving them to an issuer."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from _flavors import AnyGate, AnyResource, Flavor
from _tokens import signer
from isis_sdk import (
    Caller,
    Credential,
    IssuerOptions,
    MemoryReplayStore,
    Person,
    Service,
    SubjectKind,
)
from isis_sdk._jws import decode_segment
from isis_sdk.testing import FakeIssuer

SPEC_DIR = Path(__file__).resolve().parents[2] / "spec"
VECTOR_DIR = SPEC_DIR / "vectors" / "v1"
VECTOR_ISSUER = "https://auth.example.test"


def read_document(name: str) -> Any:
    """Return the parsed JSON of vector file ``name``; a missing or empty file raises."""
    document = json.loads((VECTOR_DIR / name).read_text())
    if not document:
        raise AssertionError(f"{name} has no entries")
    return document


def read_vectors(name: str) -> list[dict[str, Any]]:
    """Return the entries of the list-shaped vector file ``name``."""
    entries = read_document(name)
    if not isinstance(entries, list):
        raise AssertionError(f"{name} is not a list")
    return entries


def entry_ids(entries: list[dict[str, Any]]) -> list[str]:
    """Return a readable test id for each entry of a vector file."""
    return [str(entry.get("name", position)) for position, entry in enumerate(entries)]


def parse_instant(text: str) -> datetime:
    """Parse an RFC 3339 instant such as ``2026-12-20T12:00:10Z`` as aware UTC."""
    return datetime.fromisoformat(text)


def payload_of(token: str) -> dict[str, Any]:
    """Return the claims of a compact JWT without verifying it."""
    claims: dict[str, Any] = json.loads(decode_segment(token.split(".")[1]))
    return claims


def vector_issuer(moment: datetime) -> FakeIssuer:
    """Return the vector issuer, serving ``jwks.json`` and reading time as ``moment``."""
    issuer = FakeIssuer(url=VECTOR_ISSUER, clock=lambda: moment, signers=[signer("vectors")])
    issuer.jwks_body = (VECTOR_DIR / "jwks.json").read_bytes()
    return issuer


def options_at(moment: datetime, issuer: FakeIssuer) -> IssuerOptions:
    """Return options that serve ``issuer``, read time as ``moment`` and keep replays in memory."""
    return issuer.options(replay_store=MemoryReplayStore(clock=lambda: moment))


def gate_at(flavor: Flavor, moment: datetime, audience: str) -> tuple[AnyGate, FakeIssuer]:
    """Return a gate for ``audience`` on the vector issuer at ``moment``, and that issuer."""
    server = vector_issuer(moment)
    issuer = flavor.discover(VECTOR_ISSUER, options_at(moment, server))
    return flavor.gate(issuer, audience), server


def resource_at(flavor: Flavor, moment: datetime, uri: str) -> AnyResource:
    """Return a resource verifier for ``uri`` on the vector issuer at ``moment``."""
    issuer = flavor.discover(VECTOR_ISSUER, options_at(moment, vector_issuer(moment)))
    return flavor.resource(issuer, uri)


def _text(claims: dict[str, Any], name: str) -> str:
    value = claims.get(name)
    return value if isinstance(value, str) else ""


def _instant(claims: dict[str, Any], name: str) -> datetime | None:
    seconds = claims.get(name)
    if not isinstance(seconds, int) or seconds == 0:
        return None
    return datetime.fromtimestamp(seconds, UTC)


def _person_of(claims: dict[str, Any]) -> Person | None:
    person = Person(
        email=_text(claims, "email"),
        email_verified=claims.get("email_verified") is True,
        name=_text(claims, "name"),
        given_name=_text(claims, "given_name"),
        family_name=_text(claims, "family_name"),
        picture=_text(claims, "picture"),
    )
    return person if person != Person() else None


def expected_caller(claims: dict[str, Any], fallback: Credential) -> Caller:
    """Build the Caller the vector claims describe, using ``fallback`` when no credential is set."""
    kind = SubjectKind(_text(claims, "subject_type"))
    actor = claims.get("act")
    service = None
    if kind is SubjectKind.SERVICE:
        service = Service(
            name=_text(claims, "service_name"),
            slug=_text(claims, "service_slug"),
            owner_id=_text(claims, "owner_id"),
        )
    return Caller(
        subject=_text(claims, "sub"),
        kind=kind,
        credential=Credential(_text(claims, "credential") or fallback),
        client_id=_text(claims, "client_id"),
        scopes=tuple(_text(claims, "scope").split()),
        groups=tuple(claims.get("groups", ())),
        groups_stated="groups" in claims,
        person=_person_of(claims) if kind is SubjectKind.USER else None,
        service=service,
        actor=_text(actor, "sub") if isinstance(actor, dict) else "",
        token_id=_text(claims, "jti"),
        expires=_instant(claims, "exp"),
        credential_expires=_instant(claims, "credential_exp"),
        auth_time=_instant(claims, "auth_time"),
        acr=_text(claims, "acr"),
    )


def with_token_times(caller: Caller, token_claims: dict[str, Any]) -> Caller:
    """Return ``caller`` with the ``jti`` and ``exp`` of the token that carries it."""
    return replace(
        caller, token_id=_text(token_claims, "jti"), expires=_instant(token_claims, "exp")
    )
