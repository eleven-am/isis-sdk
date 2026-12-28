"""The fake issuer, used the way an app's tests use it: through the public verifiers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from _flavors import Flavor
from _tokens import Timeline, signer
from _vectors import payload_of
from isis_sdk import (
    Caller,
    Credential,
    ExpiredError,
    IncomingRequest,
    IssuerOptions,
    KeysUnavailableError,
    Person,
    Service,
    SignatureError,
    SubjectKind,
    WrongTypeError,
)
from isis_sdk.testing import AccessTokenOptions, FakeIssuer

KEY_REFETCH_INTERVAL = IssuerOptions().key_refetch_interval

ORIGIN = "https://app.example.test"
RESOURCE = "https://api.example.test/mcp"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)

PERSON = Caller(
    subject="user-1",
    kind=SubjectKind.USER,
    credential=Credential.SESSION,
    scopes=("b.write", "a.read"),
    groups=("family",),
    person=Person(email="ada@example.test", email_verified=True, name="Ada"),
)
SERVICE = Caller(
    subject="svc-1",
    kind=SubjectKind.SERVICE,
    credential=Credential.OAUTH,
    client_id="svc_1",
    scopes=("ai:budget:25",),
    service=Service(name="Agent", slug="agent", owner_id="user-9"),
)


def request_with(token: str) -> IncomingRequest:
    """A ``GET /`` request carrying ``token`` as the gate's assertion."""
    return IncomingRequest("GET", "/", {"x-isis-assertion": token})


def test_assertion_round_trips_through_the_gate(flavor: Flavor) -> None:
    fake = FakeIssuer(clock=lambda: NOW)
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)

    got = flavor.verify(gate, request_with(fake.assertion_for(ORIGIN, PERSON)))

    assert (got.subject, got.kind, got.credential) == ("user-1", SubjectKind.USER, "session")
    assert got.scopes == ("a.read", "b.write")
    assert got.groups == ("family",)
    assert got.person == PERSON.person
    assert got.expires == NOW + timedelta(seconds=60)


def test_service_assertion_carries_the_owner_and_budget_scope(flavor: Flavor) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)

    got = flavor.verify(gate, request_with(fake.assertion_for(ORIGIN, SERVICE)))

    assert got.service == SERVICE.service
    assert got.scopes == ("ai:budget:25",)


def test_bound_assertion_carries_the_given_method_and_target() -> None:
    fake = FakeIssuer()

    claims = payload_of(fake.assertion_bound_to(ORIGIN, PERSON, "POST", ORIGIN + "/upload"))

    assert (claims["htm"], claims["htu"]) == ("POST", ORIGIN + "/upload")
    assert claims["jti"], "an assertion must carry a jti"


def test_access_token_round_trips_through_the_resource(flavor: Flavor) -> None:
    fake = FakeIssuer(clock=lambda: NOW)
    resource = flavor.resource(flavor.issuer(fake.metadata(), fake.options()), RESOURCE)
    auth_time = NOW - timedelta(minutes=5)

    token = fake.access_token(
        RESOURCE, PERSON, AccessTokenOptions(auth_time=auth_time, acr="phr", amr=("pwd",))
    )
    got = flavor.verify_authorization(resource, "Bearer " + token)

    assert got.credential is Credential.OAUTH
    assert got.groups_stated
    assert got.auth_time == auth_time
    assert (got.acr, got.amr) == ("phr", ("pwd",))
    assert got.expires == NOW + timedelta(hours=1)


def test_access_token_with_a_thumbprint_is_sender_constrained() -> None:
    fake = FakeIssuer()

    claims = payload_of(fake.access_token(RESOURCE, PERSON, AccessTokenOptions(thumbprint="jkt-1")))

    assert claims["cnf"] == {"jkt": "jkt-1"}
    assert "credential" not in claims


def test_signed_claims_with_the_wrong_type_are_refused(flavor: Flavor) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)
    claims = fake.standard_claims(ORIGIN, timedelta(seconds=60))
    claims.update({"sub": "user-1", "subject_type": "user", "credential": "session"})

    with pytest.raises(WrongTypeError):
        flavor.verify(gate, request_with(fake.sign("at+jwt", claims)))


def test_an_expired_assertion_is_refused(flavor: Flavor) -> None:
    fake = FakeIssuer(clock=lambda: NOW - timedelta(hours=1))
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options(clock=lambda: NOW)), ORIGIN)

    with pytest.raises(ExpiredError):
        flavor.verify(gate, request_with(fake.assertion_for(ORIGIN, PERSON)))


def test_rotation_publishes_both_keys_so_old_and_new_tokens_verify(flavor: Flavor) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)
    before = fake.assertion_for(ORIGIN, PERSON)
    fake.rotate_key()
    after = fake.assertion_for(ORIGIN, PERSON)

    assert len(fake.jwks()["keys"]) == 2
    assert flavor.verify(gate, request_with(before)).subject == "user-1"
    assert flavor.verify(gate, request_with(after)).subject == "user-1"


def test_an_unpublished_key_id_is_an_unknown_kid(flavor: Flavor) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)
    claims = fake.standard_claims(ORIGIN, timedelta(seconds=60))

    with pytest.raises(SignatureError) as refusal:
        flavor.verify(gate, request_with(fake.sign("isis-assertion+jwt", claims, kid="nope")))

    assert refusal.value.reason == "unknown_kid"


def test_jwks_outage_fails_closed_then_recovers_after_the_refetch_interval(
    flavor: Flavor, timeline: Timeline
) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), ORIGIN)
    fake.go_offline()

    with pytest.raises(KeysUnavailableError):
        flavor.verify(gate, request_with(fake.assertion_for(ORIGIN, PERSON)))
    fake.restore_jwks()
    timeline.advance(KEY_REFETCH_INTERVAL)

    assert flavor.verify(gate, request_with(fake.assertion_for(ORIGIN, PERSON))).subject == "user-1"


def test_jwks_fetches_counts_key_requests(flavor: Flavor) -> None:
    fake = FakeIssuer()
    issuer = flavor.discover(fake.url, fake.options())
    assert fake.jwks_fetches == 0, "discovery must not download keys"

    flavor.ready(issuer)

    assert fake.jwks_fetches == 1


def test_fetcher_answers_404_for_other_addresses() -> None:
    fake = FakeIssuer()

    assert fake.fetcher()(fake.url + "/elsewhere").status == 404


def test_options_apply_overrides_after_the_fake_settings() -> None:
    fake = FakeIssuer()

    options = fake.options(leeway=timedelta(0))

    assert options.leeway == timedelta(0)
    assert options.fetcher is not None
    assert options.clock is not None


def test_a_naive_auth_time_is_refused() -> None:
    fake = FakeIssuer()

    with pytest.raises(ValueError, match="timezone-aware"):
        fake.access_token(
            RESOURCE, PERSON, AccessTokenOptions(auth_time=datetime(2026, 1, 1, 12, 0))
        )


def test_the_given_signers_are_the_published_keys() -> None:
    first, second = signer("key-1"), signer("key-2")
    fake = FakeIssuer(signers=[first, second])

    assert [key["kid"] for key in fake.jwks()["keys"]] == ["key-1", "key-2"]
    assert payload_of(fake.access_token(RESOURCE, PERSON))["iss"] == fake.url


def test_a_fixed_key_set_body_replaces_the_generated_one() -> None:
    fake = FakeIssuer()
    fake.jwks_body = b"<html>"

    assert fake.fetcher()(fake.jwks_uri).body == b"<html>"
