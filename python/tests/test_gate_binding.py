"""The gate's request binding: method, URL and the specification's binding vectors."""

from __future__ import annotations

import pytest

from _flavors import Flavor
from _gateworld import (
    AUDIENCE,
    claims_for,
    make_world,
    request_with,
    sign_assertion,
    user_caller,
    verifier_context,
)
from _vectors import read_vectors
from isis_sdk import IncomingRequest, InvalidTokenError, MalformedError, NoCredentialError
from isis_sdk._decode import DecodedClaims
from isis_sdk._gatecore import ASSERTION_HEADER, GateCore, _check_binding
from isis_sdk._target import canonical_origin
from isis_sdk.testing import FakeIssuer

CORE = GateCore(ctx=verifier_context(), audience=AUDIENCE, origin=AUDIENCE)


def decoded(htm: str | None, htu: str | None) -> DecodedClaims:
    return DecodedClaims(
        payload={}, jti="jti", htm=htm, htu=htu, exp=0, thumbprint="", carries_id_token_claims=False
    )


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


def test_a_vector_assertion_is_refused_for_a_different_path(flavor: Flavor) -> None:
    case = read_vectors("assertion_binding.json")[0]
    fake = FakeIssuer()
    issuer = flavor.issuer(fake.metadata(), fake.options())
    gate = flavor.gate(issuer, case["origin"])
    token = fake.assertion_bound_to(
        canonical_origin(case["origin"]), user_caller(), case["htm"], case["htu"]
    )

    with pytest.raises(InvalidTokenError):
        flavor.verify(gate, IncomingRequest(case["method"], "/other", {ASSERTION_HEADER: token}))
    with pytest.raises(NoCredentialError):
        flavor.verify(gate, IncomingRequest(case["method"], case["request_target"], {}))
