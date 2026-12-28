"""Resource verification: the generator's rules, then the whole path through an issuer."""

from __future__ import annotations

from collections.abc import Callable, Generator
from datetime import timedelta
from typing import Any

import pytest

from _claims import refused
from _flavors import Flavor
from _gateworld import verifier_context
from isis_sdk import (
    AudienceError,
    Credential,
    IncomingRequest,
    InvalidTokenError,
    NoCredentialError,
    SenderConstrainedError,
    SubjectKind,
    _resourcecore,
)
from isis_sdk._effects import Steps
from isis_sdk._registered import registered_claims
from isis_sdk._resourcecore import ResourceCore, read_credential, resource_verify
from isis_sdk._verify import TYPE_ACCESS_TOKEN, VerifiedToken, VerifierContext
from isis_sdk.testing.fake import FakeIssuer

RESOURCE = "https://library.example.test/api"
TOKEN = "header.payload.signature"  # noqa: S105 - a test value, not a credential
STUB_REGISTERED = {"exp": 1893456000, "iat": 0}


def stub_verify(payload: dict[str, Any], seen: list[tuple[str, str, str]]) -> Callable[..., Any]:
    def verify_token(
        ctx: VerifierContext, raw: str, audience: str, token_type: str
    ) -> Generator[Any, None, VerifiedToken]:
        seen.append((raw, audience, token_type))
        return VerifiedToken(payload=payload, claims=registered_claims(STUB_REGISTERED | payload))
        yield

    return verify_token


def step(
    monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any], authorization: str | None
) -> tuple[Any, list[tuple[str, str, str]]]:
    seen: list[tuple[str, str, str]] = []
    monkeypatch.setattr(_resourcecore, "verify_token", stub_verify(payload, seen))
    core = ResourceCore(ctx=verifier_context(), audience=RESOURCE)
    steps: Steps[Any] = resource_verify(core, authorization)
    try:
        next(steps)
    except StopIteration as stop:
        return stop.value, seen
    raise AssertionError("the stub asks for no effect")


def access_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"sub": "user-1", "subject_type": "user", "jti": "t-1"}
    payload.update(overrides)
    return payload


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
def test_bearer_scheme_is_case_insensitive(scheme: str) -> None:
    assert read_credential(f"{scheme} {TOKEN}") == TOKEN


def test_authorization_is_trimmed_and_split_at_the_first_space() -> None:
    assert read_credential(f"  Bearer   {TOKEN}  ") == TOKEN
    assert read_credential("Bearer a b") == "a b"


@pytest.mark.parametrize(
    "value", [None, "", "   ", "Bearer", "Bearer ", "Basic abc", "Bearer\tabc"]
)
def test_missing_or_unrecognised_authorization_is_no_credential(value: str | None) -> None:
    with pytest.raises(NoCredentialError):
        read_credential(value)


@pytest.mark.parametrize("value", ["DPoP abc", "dpop abc", "DPOP  abc"])
def test_dpop_scheme_is_unsupported(value: str) -> None:
    with pytest.raises(InvalidTokenError) as raised:
        read_credential(value)
    assert raised.value.reason == "unsupported_scheme"
    assert raised.value.detail
    assert raised.value.status == 401


def test_dpop_without_a_token_is_no_credential() -> None:
    with pytest.raises(NoCredentialError):
        read_credential("DPoP")


def test_access_token_is_verified_for_the_resource_audience(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller, seen = step(monkeypatch, access_payload(), f"Bearer {TOKEN}")
    assert seen == [(TOKEN, RESOURCE, TYPE_ACCESS_TOKEN)]
    assert caller.credential is Credential.OAUTH
    assert caller.kind is SubjectKind.USER


def test_credential_claim_overrides_the_oauth_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    caller, _ = step(monkeypatch, access_payload(credential="user_key"), f"Bearer {TOKEN}")
    assert caller.credential is Credential.USER_KEY


@pytest.mark.parametrize("name", ["nonce", "at_hash", "c_hash"])
def test_identity_token_members_are_refused(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    with refused():
        step(monkeypatch, access_payload(**{name: None}), f"Bearer {TOKEN}")


def test_dpop_bound_token_is_sender_constrained(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SenderConstrainedError) as raised:
        step(monkeypatch, access_payload(cnf={"jkt": "abc"}), f"Bearer {TOKEN}")
    assert raised.value.reason == "sender_constrained"
    assert raised.value.detail


def test_invalid_claims_are_malformed(monkeypatch: pytest.MonkeyPatch) -> None:
    with refused():
        step(monkeypatch, access_payload(groups="admins"), f"Bearer {TOKEN}")


def test_missing_authorization_stops_before_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str, str]] = []
    monkeypatch.setattr(_resourcecore, "verify_token", stub_verify({}, seen))
    core = ResourceCore(ctx=verifier_context(), audience=RESOURCE)
    with pytest.raises(NoCredentialError):
        next(resource_verify(core, None))
    assert seen == []


class World:
    def __init__(self, flavor: Flavor) -> None:
        self.flavor = flavor
        self.fake = FakeIssuer()
        self.issuer = flavor.issuer(self.fake.metadata(), self.fake.options())

    def token(self, **overrides: Any) -> str:
        claims = self.fake.standard_claims(RESOURCE, timedelta(hours=1))
        claims.update(access_payload())
        claims.update(overrides)
        return self.fake.sign(TYPE_ACCESS_TOKEN, claims)

    def verify(self, authorization: str | None, uri: str = RESOURCE) -> Any:
        resource = self.flavor.resource(self.issuer, uri)
        return self.flavor.verify_authorization(resource, authorization)


def test_resource_accepts_a_bearer_access_token(flavor: Flavor) -> None:
    world = World(flavor)
    caller = world.verify(f"Bearer {world.token(scope='read write', groups=['staff'])}")
    assert caller.subject == "user-1"
    assert caller.credential is Credential.OAUTH
    assert caller.scopes == ("read", "write")
    assert caller.groups == ("staff",)
    assert caller.groups_stated


def test_resource_reads_the_authorization_header_of_a_request(flavor: Flavor) -> None:
    world = World(flavor)
    resource = flavor.resource(world.issuer, RESOURCE)
    request = IncomingRequest("POST", "/api/items", {"AUTHORIZATION": f"Bearer {world.token()}"})
    assert flavor.verify_resource(resource, request).subject == "user-1"


def test_resource_without_authorization_has_no_credential(flavor: Flavor) -> None:
    world = World(flavor)
    resource = flavor.resource(world.issuer, RESOURCE)
    with pytest.raises(NoCredentialError):
        flavor.verify_resource(resource, IncomingRequest("GET", "/", {}))


def test_resource_audience_is_the_canonical_address(flavor: Flavor) -> None:
    world = World(flavor)
    resource = flavor.resource(world.issuer, "HTTPS://Library.Example.Test:443/api")
    assert resource.audience == RESOURCE


@pytest.mark.parametrize(
    ("uri", "audience"),
    [
        ("https://library.example.test/mcp/", "https://library.example.test/mcp/"),
        ("https://library.example.test/", "https://library.example.test/"),
        ("https://Library.Example.Test:443", "https://library.example.test"),
        ("https://library.example.test/a%2Fb/?x=1#top", "https://library.example.test/a%2Fb/"),
    ],
)
def test_resource_audience_keeps_the_path_exactly(flavor: Flavor, uri: str, audience: str) -> None:
    world = World(flavor)
    assert flavor.resource(world.issuer, uri).audience == audience


@pytest.mark.parametrize(
    ("uri", "token_aud", "accepted"),
    [
        ("https://library.example.test/mcp/", "https://library.example.test/mcp/", True),
        ("https://library.example.test/mcp/", "https://library.example.test/mcp", False),
        ("https://library.example.test/mcp", "https://library.example.test/mcp/", False),
        ("https://library.example.test/", "https://library.example.test/", True),
        ("https://library.example.test/", "https://library.example.test", False),
    ],
)
def test_resource_accepts_only_the_audience_with_the_same_trailing_slash(
    flavor: Flavor, uri: str, token_aud: str, accepted: bool
) -> None:
    world = World(flavor)
    authorization = f"Bearer {world.token(aud=token_aud)}"
    if accepted:
        assert world.verify(authorization, uri).subject == "user-1"
        return
    with pytest.raises(AudienceError):
        world.verify(authorization, uri)


def test_resource_audience_can_be_overridden(flavor: Flavor) -> None:
    world = World(flavor)
    resource = flavor.resource(world.issuer, RESOURCE, audience="urn:library")
    assert resource.audience == "urn:library"


def test_resource_refuses_a_token_for_another_audience(flavor: Flavor) -> None:
    world = World(flavor)
    token = world.token(aud="https://other.example.test/api")
    with pytest.raises(InvalidTokenError) as raised:
        world.verify(f"Bearer {token}")
    assert raised.value.reason == "wrong_aud"


def test_resource_refuses_an_assertion_typed_token(flavor: Flavor) -> None:
    world = World(flavor)
    claims = world.fake.standard_claims(RESOURCE, timedelta(hours=1))
    claims.update(access_payload())
    token = world.fake.sign("isis-assertion+jwt", claims)
    with pytest.raises(InvalidTokenError) as raised:
        world.verify(f"Bearer {token}")
    assert raised.value.reason == "wrong_typ"


def test_resource_refuses_dpop_scheme(flavor: Flavor) -> None:
    world = World(flavor)
    with pytest.raises(InvalidTokenError) as raised:
        world.verify(f"DPoP {world.token()}")
    assert raised.value.reason == "unsupported_scheme"


def test_resource_refuses_a_dpop_bound_token(flavor: Flavor) -> None:
    world = World(flavor)
    with pytest.raises(SenderConstrainedError) as raised:
        world.verify(f"Bearer {world.token(cnf={'jkt': 'abc'})}")
    assert raised.value.reason == "sender_constrained"


def test_resource_refuses_an_identity_token(flavor: Flavor) -> None:
    world = World(flavor)
    with refused():
        world.verify(f"Bearer {world.token(nonce='n')}")


def test_resource_does_not_consume_the_token_id(flavor: Flavor) -> None:
    world = World(flavor)
    authorization = f"Bearer {world.token()}"
    assert world.verify(authorization).token_id == "t-1"  # noqa: S105 - a token ID, not a password
    assert world.verify(authorization).token_id == "t-1"  # noqa: S105 - a token ID, not a password


def test_resource_rejects_a_uri_without_a_host(flavor: Flavor) -> None:
    from isis_sdk import ConfigurationError

    world = World(flavor)
    with pytest.raises(ConfigurationError):
        flavor.resource(world.issuer, "/api")


def test_resource_rejects_a_uri_with_an_invalid_escape(flavor: Flavor) -> None:
    from isis_sdk import ConfigurationError

    world = World(flavor)
    with pytest.raises(ConfigurationError):
        flavor.resource(world.issuer, "https://host/%zz")


@pytest.mark.parametrize(
    "uri", ["https://host/api#%zz", "https://host/api#frag%2", "https://host/#%"]
)
def test_resource_rejects_a_uri_with_an_invalid_escape_in_its_fragment(
    flavor: Flavor, uri: str
) -> None:
    from isis_sdk import ConfigurationError

    world = World(flavor)
    with pytest.raises(ConfigurationError):
        flavor.resource(world.issuer, uri)
