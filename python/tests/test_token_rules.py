"""The verification rules T1 to T12 through the public issuers."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest

from _flavors import Flavor
from _tokens import (
    START,
    KeyServer,
    Timeline,
    build_issuer,
    compact,
    mint,
    signer,
    standard_claims,
    verify_raw,
)
from isis_sdk import (
    ConfigurationError,
    DisallowedAlgorithmError,
    ExpiredError,
    InvalidTokenError,
    MalformedError,
    NotYetValidError,
    WrongTypeError,
    status_for,
)
from isis_sdk._verify import TYPE_ACCESS_TOKEN, TYPE_ASSERTION
from isis_sdk.errors import AudienceError, TokenIssuerError

KEY_1 = signer("key-1")
KEY_2 = signer("key-2")
START_SECONDS = int(START.timestamp())
HOUR_CLAIMS = standard_claims(exp=START_SECONDS + 3600)


def reason_of(flavor: Flavor, issuer: Any, raw: str, **kwargs: Any) -> str:
    with pytest.raises(InvalidTokenError) as caught:
        verify_raw(flavor, issuer, raw, **kwargs)
    return caught.value.reason


def valid_token() -> str:
    return mint(KEY_1, HOUR_CLAIMS)


def test_valid_token_returns_its_payload(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"


def test_token_of_the_access_token_type_is_verified_against_that_type(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    raw = mint(KEY_1, HOUR_CLAIMS, typ=TYPE_ACCESS_TOKEN)
    assert verify_raw(flavor, issuer, raw, token_type=TYPE_ACCESS_TOKEN)["jti"] == "token-1"


@pytest.mark.parametrize("raw", ["", "abc", "a.b.c.d", "a$b.c.d"])
def test_structurally_invalid_token_is_malformed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, raw: str
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(MalformedError):
        verify_raw(flavor, issuer, raw)
    assert key_server.jwks_fetches == 0


@pytest.mark.parametrize("algorithm", ["none", "HS256", "ES256"])
def test_other_algorithm_is_refused_before_keys_are_loaded(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, algorithm: str
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    raw = compact({"alg": algorithm, "typ": TYPE_ASSERTION}, b"{}", None)
    with pytest.raises(DisallowedAlgorithmError):
        verify_raw(flavor, issuer, raw)
    assert key_server.jwks_fetches == 0


def test_wrong_type_is_refused_before_keys_are_loaded(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(WrongTypeError):
        verify_raw(flavor, issuer, mint(KEY_1, HOUR_CLAIMS, typ=TYPE_ACCESS_TOKEN))
    assert key_server.jwks_fetches == 0


def test_token_without_a_type_is_wrong_type(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(WrongTypeError):
        verify_raw(flavor, issuer, mint(KEY_1, HOUR_CLAIMS, typ=None))


def test_unknown_kid_is_refused(flavor: Flavor, key_server: KeyServer, timeline: Timeline) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    assert reason_of(flavor, issuer, mint(KEY_2, HOUR_CLAIMS)) == "unknown_kid"


def test_wrong_signature_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    raw = KEY_2.sign(TYPE_ASSERTION, HOUR_CLAIMS, key_id="key-1")
    assert reason_of(flavor, issuer, raw) == "bad_signature"


def test_payload_that_is_not_an_object_is_malformed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    header = {"alg": "RS256", "typ": TYPE_ASSERTION, "kid": "key-1"}
    with pytest.raises(MalformedError):
        verify_raw(flavor, issuer, compact(header, b"[1]", KEY_1))


def test_payload_with_nan_is_malformed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    header = {"alg": "RS256", "typ": TYPE_ASSERTION, "kid": "key-1"}
    payload = json.dumps(HOUR_CLAIMS).replace("}", ', "x": NaN}').encode()
    with pytest.raises(MalformedError):
        verify_raw(flavor, issuer, compact(header, payload, KEY_1))


@pytest.mark.parametrize("missing", ["exp", "iat"])
def test_token_without_exp_or_iat_is_malformed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, missing: str
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(MalformedError):
        verify_raw(flavor, issuer, mint(KEY_1, standard_claims(**{missing: None})))


def test_token_from_another_issuer_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(TokenIssuerError) as caught:
        verify_raw(flavor, issuer, mint(KEY_1, standard_claims(iss="https://evil.test")))
    assert status_for(caught.value) == 401


def test_token_for_another_audience_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    with pytest.raises(AudienceError):
        verify_raw(flavor, issuer, mint(KEY_1, standard_claims(aud="https://other.test")))


def test_token_valid_only_in_the_future_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    claims = standard_claims(nbf=START_SECONDS + 3600, exp=START_SECONDS + 7200)
    with pytest.raises(NotYetValidError):
        verify_raw(flavor, issuer, mint(KEY_1, claims))


def test_token_issued_in_the_future_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    claims = standard_claims(iat=START_SECONDS + 3600, exp=START_SECONDS + 7200)
    with pytest.raises(NotYetValidError):
        verify_raw(flavor, issuer, mint(KEY_1, claims))


def test_expired_token_is_refused_after_the_leeway(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    raw = mint(KEY_1)
    timeline.advance(timedelta(seconds=90))
    assert verify_raw(flavor, issuer, raw)["jti"] == "token-1"
    timeline.advance(timedelta(microseconds=1))
    with pytest.raises(ExpiredError):
        verify_raw(flavor, issuer, raw)


def test_zero_leeway_refuses_a_token_the_moment_it_expires(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline, leeway=timedelta(0))
    raw = mint(KEY_1)
    timeline.advance(timedelta(seconds=60))
    assert verify_raw(flavor, issuer, raw)["jti"] == "token-1"
    timeline.advance(timedelta(microseconds=1))
    with pytest.raises(ExpiredError):
        verify_raw(flavor, issuer, raw)


@pytest.mark.parametrize("leeway", [timedelta(0), timedelta(seconds=15), timedelta(seconds=30)])
def test_leeway_within_bounds_is_accepted(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, leeway: timedelta
) -> None:
    build_issuer(flavor, key_server, timeline, leeway=leeway)


@pytest.mark.parametrize("leeway", [timedelta(seconds=-1), timedelta(seconds=30, microseconds=1)])
def test_leeway_outside_zero_to_thirty_seconds_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, leeway: timedelta
) -> None:
    with pytest.raises(ConfigurationError):
        build_issuer(flavor, key_server, timeline, leeway=leeway)
