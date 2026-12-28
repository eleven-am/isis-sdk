"""A fake issuer, a replay store and an issuer of either flavour, wired for gate tests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from _flavors import AnyGate, AnyIssuer, Flavor
from isis_sdk import (
    Caller,
    Credential,
    IncomingRequest,
    MemoryReplayStore,
    Person,
    Service,
    SubjectKind,
)
from isis_sdk._gatecore import ASSERTION_HEADER
from isis_sdk._jws import ALGORITHM_RS256
from isis_sdk._verify import TYPE_ASSERTION, VerifierContext
from isis_sdk.options import system_clock
from isis_sdk.testing import FakeIssuer

ASSERTION_LIFETIME = timedelta(seconds=60)
AUDIENCE = "https://app.example.com"
ISSUER_URL = "https://isis.test"
LEEWAY = timedelta(seconds=30)


def verifier_context(
    *, leeway: timedelta = LEEWAY, clock: Callable[[], datetime] = system_clock
) -> VerifierContext:
    """A context for core-level tests: RS256 for ``ISSUER_URL``, 30 s leeway, the system clock."""
    return VerifierContext(
        issuer_url=ISSUER_URL, algorithms=(ALGORITHM_RS256,), leeway=leeway, clock=clock
    )


@dataclass
class World:
    """One fake issuer with an issuer and a gate of the flavour under test."""

    flavor: Flavor
    fake: FakeIssuer
    issuer: AnyIssuer
    gate: AnyGate


def make_world(flavor: Flavor, **option_overrides: Any) -> World:
    """Build a world whose issuer uses a fresh in-memory replay store unless overridden."""
    fake = FakeIssuer()
    overrides = {"replay_store": MemoryReplayStore(), **option_overrides}
    issuer = flavor.issuer(fake.metadata(), fake.options(**overrides))
    return World(flavor, fake, issuer, flavor.gate(issuer, AUDIENCE))


def user_caller() -> Caller:
    """A person with a session, two scopes and one group."""
    return Caller(
        subject="user-1",
        kind=SubjectKind.USER,
        credential=Credential.SESSION,
        client_id="web",
        scopes=("read", "write"),
        groups=("staff",),
        person=Person(email="ada@example.com", email_verified=True, family_name="Lovelace"),
    )


def service_caller() -> Caller:
    """A service with an OAuth credential and an owner."""
    return Caller(
        subject="svc-1",
        kind=SubjectKind.SERVICE,
        credential=Credential.OAUTH,
        client_id="svc",
        scopes=("read",),
        service=Service(name="Reports", slug="reports", owner_id="owner-1"),
    )


def request_with(assertion: str, method: str = "GET", target: str = "/") -> IncomingRequest:
    """A request carrying ``assertion`` in the assertion header."""
    return IncomingRequest(method, target, {ASSERTION_HEADER: assertion})


def claims_for(world: World, caller: Caller, **extra: Any) -> dict[str, Any]:
    """Standard claims for a gate assertion for ``caller``, bound to ``GET /``, plus ``extra``."""
    claims = world.fake.standard_claims(AUDIENCE, ASSERTION_LIFETIME)
    claims.update(
        sub=caller.subject,
        subject_type=caller.kind.value,
        credential=caller.credential.value,
        htm="GET",
        htu=AUDIENCE + "/",
    )
    claims.update(extra)
    return {name: value for name, value in claims.items() if value is not ABSENT}


def sign_assertion(world: World, claims: dict[str, Any]) -> str:
    """Sign ``claims`` as an assertion with the world's current key."""
    return world.fake.sign(TYPE_ASSERTION, claims)


class _Absent:
    """Marks a claim to leave out."""


ABSENT = _Absent()
