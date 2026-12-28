"""The gate's request binding: method, URL and the specification's binding vectors."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from _flavors import Flavor
from _gateworld import AUDIENCE, claims_for, make_world, request_with, sign_assertion, user_caller
from isis_sdk import IncomingRequest, InvalidTokenError, MalformedError, NoCredentialError
from isis_sdk._decode import DecodedClaims
from isis_sdk._gatecore import GateCore, _check_binding
from isis_sdk._target import canonical_origin
from isis_sdk._verify import VerifierContext
from isis_sdk.testing import FakeIssuer

CORE = GateCore(
    ctx=VerifierContext(
        issuer_url="https://isis.test",
        algorithms=("RS256",),
        leeway=timedelta(seconds=30),
        clock=lambda: datetime.now(UTC),
    ),
    audience=AUDIENCE,
    origin=AUDIENCE,
)


def decoded(htm: str | None, htu: str | None) -> DecodedClaims:
    return DecodedClaims({}, "jti", htm, htu, 0, "", False)


@pytest.mark.parametrize(
    ("htm", "htu"),
    [(None, AUDIENCE + "/"), ("", AUDIENCE + "/"), ("GET", None)],
)
def test_a_missing_binding_claim_is_malformed(htm: str | None, htu: str | None) -> None:
    with pytest.raises(MalformedError):
        _check_binding(CORE, decoded(htm, htu), IncomingRequest("GET", "/", {}))


def test_a_method_in_another_case_is_refused() -> None:
    with pytest.raises(InvalidTokenError) as raised:
        _check_binding(CORE, decoded("get", AUDIENCE + "/"), IncomingRequest("GET", "/", {}))

    assert raised.value.reason == "wrong_htm"


@pytest.mark.parametrize(
    ("htu", "target", "accepted"),
    [
        (AUDIENCE + "/library", "/library", True),
        (AUDIENCE + "/library", "/library?page=2#top", True),
        (AUDIENCE + "/library", AUDIENCE + "/library", True),
        ("HTTPS://APP.example.com:443/library", "/library", True),
        (AUDIENCE + "/a%7eb", "/a~b", True),
        (AUDIENCE + "/library", "/admin", False),
        (AUDIENCE + "/library", "/library/", False),
        (AUDIENCE + "/a%2Fb", "/a/b", False),
        (AUDIENCE + "/library", "//library", False),
        ("not a url", "/library", False),
        ("", "/library", False),
        (AUDIENCE + "/library", "/library%zz", False),
    ],
)
def test_the_bound_url_must_match_the_request_path(htu: str, target: str, accepted: bool) -> None:
    request = IncomingRequest("GET", target, {})
    claims = decoded("GET", htu)

    if accepted:
        _check_binding(CORE, claims, request)
        return
    with pytest.raises(InvalidTokenError) as raised:
        _check_binding(CORE, claims, request)
    assert raised.value.reason == "wrong_htu"


def test_the_request_is_checked_against_the_assertion_end_to_end(flavor: Flavor) -> None:
    world = make_world(flavor)

    def assertion() -> str:
        return world.fake.assertion_bound_to(AUDIENCE, user_caller(), "GET", AUDIENCE + "/library")

    accepted = [("GET", "/library"), ("GET", "/library?page=2")]
    for method, target in accepted:
        flavor.verify(world.gate, request_with(assertion(), method, target))
    for method, target, reason in [
        ("POST", "/library", "wrong_htm"),
        ("GET", "/admin", "wrong_htu"),
    ]:
        with pytest.raises(InvalidTokenError) as raised:
            flavor.verify(world.gate, request_with(assertion(), method, target))
        assert raised.value.reason == reason, f"{method} {target}"


def test_an_assertion_bound_by_only_one_claim_is_malformed(flavor: Flavor) -> None:
    world = make_world(flavor)
    for left_out in ("htm", "htu"):
        claims = claims_for(world, user_caller())
        del claims[left_out]
        with pytest.raises(MalformedError):
            flavor.verify(world.gate, request_with(sign_assertion(world, claims)))


def test_a_binding_failure_does_not_burn_the_assertion(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())
    with pytest.raises(InvalidTokenError):
        flavor.verify(world.gate, request_with(token, "POST", "/"))

    assert flavor.verify(world.gate, request_with(token)).subject == "user-1"


def binding_cases(spec_dir: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads(
        (spec_dir / "vectors" / "v1" / "assertion_binding.json").read_text()
    )
    assert cases, "assertion_binding.json has no cases"
    return cases


def test_every_binding_vector_is_accepted(flavor: Flavor, spec_dir: Path) -> None:
    for case in binding_cases(spec_dir):
        fake = FakeIssuer()
        issuer = flavor.issuer(fake.metadata(), fake.options())
        audience = canonical_origin(case["origin"])
        gate = flavor.gate(issuer, case["origin"])
        token = fake.assertion_bound_to(audience, user_caller(), case["htm"], case["htu"])
        request = IncomingRequest(
            case["method"], case["request_target"], {"x-isis-assertion": token}
        )

        caller = flavor.verify(gate, request)

        assert caller.subject == "user-1", f"vector {case['request_target']!r}"


def test_a_vector_assertion_is_refused_for_a_different_path(flavor: Flavor, spec_dir: Path) -> None:
    case = binding_cases(spec_dir)[0]
    fake = FakeIssuer()
    issuer = flavor.issuer(fake.metadata(), fake.options())
    gate = flavor.gate(issuer, case["origin"])
    token = fake.assertion_bound_to(
        canonical_origin(case["origin"]), user_caller(), case["htm"], case["htu"]
    )

    with pytest.raises(InvalidTokenError):
        flavor.verify(gate, IncomingRequest(case["method"], "/other", {"x-isis-assertion": token}))
    with pytest.raises(NoCredentialError):
        flavor.verify(gate, IncomingRequest(case["method"], case["request_target"], {}))
