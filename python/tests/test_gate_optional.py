"""The optional gate: anonymous requests, identity headers and presented assertions."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from _flavors import Flavor
from _gateworld import AUDIENCE, make_world, request_with, user_caller
from isis_sdk import ExpiredError, IncomingRequest, InvalidTokenError, MalformedError
from isis_sdk._effects import Steps
from isis_sdk._gatecore import (
    ASSERTION_HEADER,
    IDENTITY_HEADERS,
    build_gate_core,
    gate_verify_optional,
)
from isis_sdk._verify import VerifierContext
from isis_sdk.caller import Caller

CORE = build_gate_core(
    VerifierContext(
        issuer_url="https://isis.test",
        algorithms=("RS256",),
        leeway=timedelta(seconds=30),
        clock=lambda: datetime.now(UTC),
    ),
    AUDIENCE,
)


def anonymous_outcome(steps: Steps[Caller | None]) -> Caller | None:
    """Run a generator that performs no effect and return its result."""
    try:
        next(steps)
    except StopIteration as done:
        return done.value  # type: ignore[no-any-return]
    raise AssertionError("an anonymous request must not need keys or a replay store")


def test_a_request_without_headers_is_anonymous() -> None:
    assert anonymous_outcome(gate_verify_optional(CORE, IncomingRequest("GET", "/", {}))) is None


def test_other_isis_headers_and_an_empty_assertion_are_anonymous() -> None:
    headers = {"x-isis-vary": "Cookie", "x-isis-user-id": "", ASSERTION_HEADER: ""}

    outcome = anonymous_outcome(gate_verify_optional(CORE, IncomingRequest("GET", "/", headers)))

    assert outcome is None


@pytest.mark.parametrize("name", sorted(IDENTITY_HEADERS - {ASSERTION_HEADER}))
def test_an_identity_header_without_an_assertion_is_malformed(name: str) -> None:
    for spelled in (name, name.upper(), name.replace("-", "_")):
        steps = gate_verify_optional(CORE, IncomingRequest("GET", "/", [(spelled, "value")]))
        with pytest.raises(MalformedError):
            next(steps)


def test_a_second_assertion_header_is_an_identity_header_when_the_first_is_empty() -> None:
    headers = [(ASSERTION_HEADER, ""), ("X-Isis-Assertion", "token")]

    with pytest.raises(MalformedError):
        next(gate_verify_optional(CORE, IncomingRequest("GET", "/", headers)))


def anonymous_vectors(spec_dir: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(
        (spec_dir / "vectors" / "v1" / "anonymous.json").read_text()
    )
    return document


def test_the_identity_headers_are_the_specification_list(spec_dir: Path) -> None:
    names = anonymous_vectors(spec_dir)["identity_header_names"]

    assert set(names) == IDENTITY_HEADERS


def test_an_optional_gate_returns_none_for_an_anonymous_request(flavor: Flavor) -> None:
    world = make_world(flavor)

    assert flavor.verify_optional(world.gate, IncomingRequest("GET", "/", {})) is None


def test_an_optional_gate_returns_the_caller_of_a_valid_assertion(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())

    caller = flavor.verify_optional(world.gate, request_with(token))

    assert caller is not None
    assert caller.subject == "user-1"


def test_an_optional_gate_never_treats_a_bad_assertion_as_anonymous(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())
    flavor.verify_optional(world.gate, request_with(token))

    with pytest.raises(InvalidTokenError) as replayed:
        flavor.verify_optional(world.gate, request_with(token))
    with pytest.raises(MalformedError):
        flavor.verify_optional(world.gate, request_with("not-a-jwt"))
    with pytest.raises(InvalidTokenError) as wrong_method:
        flavor.verify_optional(
            world.gate, request_with(world.fake.assertion_for(AUDIENCE, user_caller()), "POST")
        )

    assert replayed.value.reason == "replayed"
    assert wrong_method.value.reason == "wrong_htm"
    assert not isinstance(replayed.value, ExpiredError)


def test_an_optional_gate_refuses_identity_headers_without_an_assertion(flavor: Flavor) -> None:
    world = make_world(flavor)

    with pytest.raises(MalformedError):
        flavor.verify_optional(world.gate, IncomingRequest("GET", "/", {"x_isis_scopes": "admin"}))
