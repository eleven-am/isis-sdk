"""The gate verifier: construction, credentials, token failures and replay."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from _flavors import Flavor
from _gateworld import (
    ABSENT,
    AUDIENCE,
    World,
    claims_for,
    make_world,
    request_with,
    service_caller,
    user_caller,
)
from isis_sdk import (
    AudienceError,
    ConfigurationError,
    Credential,
    ExpiredError,
    IncomingRequest,
    InvalidTokenError,
    KeysUnavailableError,
    MalformedError,
    NoCredentialError,
    NotYetValidError,
    ReplayUnavailableError,
    SignatureError,
    SubjectKind,
    TokenIssuerError,
    WrongTypeError,
    status_for,
)
from isis_sdk._gatecore import build_gate_core
from isis_sdk._verify import VerifierContext

CONTEXT = VerifierContext(
    issuer_url="https://isis.test",
    algorithms=("RS256",),
    leeway=timedelta(seconds=30),
    clock=lambda: datetime.now(UTC),
)


@pytest.mark.parametrize(
    "audience",
    ["", "app.example.com", "/relative", "https://user@app.example.com", "https://:8443"],
)
def test_a_gate_refuses_an_unusable_audience(audience: str) -> None:
    with pytest.raises(ConfigurationError):
        build_gate_core(CONTEXT, audience)


@pytest.mark.parametrize(
    ("audience", "want_audience", "want_origin"),
    [
        ("https://App.Example.com:443", "https://app.example.com", "https://app.example.com"),
        ("https://app.example.com/", "https://app.example.com", "https://app.example.com"),
        (
            "http://app.example.com:8080/x",
            "http://app.example.com:8080/x",
            "http://app.example.com:8080",
        ),
    ],
)
def test_a_gate_canonicalises_its_audience(
    audience: str, want_audience: str, want_origin: str
) -> None:
    core = build_gate_core(CONTEXT, audience)

    assert (core.audience, core.origin) == (want_audience, want_origin)


def test_a_gate_without_an_assertion_has_no_credential(flavor: Flavor) -> None:
    world = make_world(flavor)
    request = IncomingRequest("GET", "/", {"x-isis-user-id": "user-1", "x-isis-scopes": "admin"})

    with pytest.raises(NoCredentialError):
        flavor.verify(world.gate, request)
    with pytest.raises(NoCredentialError):
        flavor.verify(world.gate, IncomingRequest("GET", "/", {"X-Isis-Assertion": ""}))


def test_a_user_assertion_becomes_a_caller(flavor: Flavor) -> None:
    world = make_world(flavor)
    expected = user_caller()

    caller = flavor.verify(world.gate, request_with(world.fake.assertion_for(AUDIENCE, expected)))

    assert caller.subject == "user-1"
    assert caller.kind is SubjectKind.USER
    assert caller.credential is Credential.SESSION
    assert caller.client_id == "web"
    assert caller.has_scope("write")
    assert not caller.has_scope("admin")
    assert caller.groups == ("staff",)
    assert caller.person is not None
    assert caller.person.email == "ada@example.com"
    assert caller.person.email_verified
    assert caller.person.family_name == "Lovelace"
    assert caller.token_id
    assert caller.expires is not None
    assert caller.expires > datetime.now(UTC)


def test_a_service_assertion_becomes_a_caller_with_a_service(flavor: Flavor) -> None:
    world = make_world(flavor)

    caller = flavor.verify(
        world.gate, request_with(world.fake.assertion_for(AUDIENCE, service_caller()))
    )

    assert caller.kind is SubjectKind.SERVICE
    assert caller.person is None
    assert caller.service is not None
    assert (caller.service.slug, caller.service.owner_id) == ("reports", "owner-1")


def test_the_gate_reports_the_canonical_audience(flavor: Flavor) -> None:
    world = make_world(flavor)

    assert world.gate.audience == AUDIENCE


def test_a_header_name_is_matched_in_any_case(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())

    caller = flavor.verify(world.gate, IncomingRequest("GET", "/", [("X-ISIS-Assertion", token)]))

    assert caller.subject == "user-1"


def refused(world: World, claims: dict[str, Any], typ: str = "isis-assertion+jwt") -> Exception:
    token = world.fake.sign(typ, claims)
    with pytest.raises(InvalidTokenError) as raised:
        world.flavor.verify(world.gate, request_with(token))
    return raised.value


def test_a_token_for_another_audience_is_refused(flavor: Flavor) -> None:
    world = make_world(flavor)
    claims = claims_for(world, user_caller(), aud="https://other.example.com")

    assert isinstance(refused(world, claims), AudienceError)


def test_an_access_token_is_not_an_assertion(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.access_token(AUDIENCE, user_caller())

    with pytest.raises(WrongTypeError):
        flavor.verify(world.gate, request_with(token))


def test_expired_foreign_and_future_tokens_are_refused(flavor: Flavor) -> None:
    world = make_world(flavor)
    now = int(datetime.now(UTC).timestamp())
    cases = {
        ExpiredError: claims_for(world, user_caller(), exp=now - 3600, iat=now - 7200),
        TokenIssuerError: claims_for(world, user_caller(), iss="https://elsewhere.example"),
        NotYetValidError: claims_for(world, user_caller(), nbf=now + 3600, iat=now + 3600),
    }

    for error_type, claims in cases.items():
        error = refused(world, claims)
        assert isinstance(error, error_type), f"want {error_type.__name__}, got {error!r}"


def test_a_tampered_signature_is_refused(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())

    with pytest.raises(SignatureError):
        flavor.verify(world.gate, request_with(token[:-4] + "AAAA"))


def test_garbage_is_malformed(flavor: Flavor) -> None:
    world = make_world(flavor)

    with pytest.raises(MalformedError):
        flavor.verify(world.gate, request_with("not-a-jwt"))


def test_an_assertion_without_a_jti_is_malformed(flavor: Flavor) -> None:
    world = make_world(flavor)

    assert isinstance(refused(world, claims_for(world, user_caller(), jti="")), MalformedError)
    assert isinstance(refused(world, claims_for(world, user_caller(), jti=ABSENT)), MalformedError)


def test_an_assertion_presented_twice_is_replayed(flavor: Flavor) -> None:
    world = make_world(flavor)
    request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))
    flavor.verify(world.gate, request)

    with pytest.raises(InvalidTokenError) as raised:
        flavor.verify(world.gate, request)

    assert raised.value.reason == "replayed"
    assert status_for(raised.value) == 401


class FailingStore:
    def remember(self, key: str, expires_at: datetime) -> bool:
        raise RuntimeError("the replay cache is full")


def test_a_failing_replay_store_makes_the_gate_unavailable(flavor: Flavor) -> None:
    world = make_world(flavor, replay_store=FailingStore())
    request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))

    with pytest.raises(ReplayUnavailableError) as raised:
        flavor.verify(world.gate, request)

    assert status_for(raised.value) == 503


def test_unavailable_keys_make_the_gate_unavailable(flavor: Flavor) -> None:
    world = make_world(flavor)
    token = world.fake.assertion_for(AUDIENCE, user_caller())
    world.fake.fail_jwks(503)

    with pytest.raises(KeysUnavailableError) as raised:
        flavor.verify(world.gate, request_with(token))

    assert status_for(raised.value) == 503


def test_claims_that_break_the_caller_rules_are_malformed(flavor: Flavor) -> None:
    world = make_world(flavor)
    cases: dict[str, dict[str, Any]] = {
        "no subject type": {"subject_type": ABSENT},
        "unknown subject type": {"subject_type": "robot"},
        "no credential": {"credential": ABSENT},
        "unknown credential": {"credential": "cookie"},
        "no subject": {"sub": ""},
        "scope not a string": {"scope": ["read"]},
        "amr not a list": {"amr": "pwd"},
        "credential_exp null": {"credential_exp": None},
    }

    for name, extra in cases.items():
        error = refused(world, claims_for(world, user_caller(), **extra))
        assert isinstance(error, MalformedError), f"{name}: got {error!r}"
