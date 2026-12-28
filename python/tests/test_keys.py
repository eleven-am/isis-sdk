"""JWKS parsing, key selection and the key cache state machine."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest

from _tokens import compact, signer
from isis_sdk import FetchResponse
from isis_sdk._jws import ParsedJWS, parse_compact
from isis_sdk._keys import KeySnapshot, KeyState, SigningKey, parse_jwks
from isis_sdk.errors import KeysUnavailableError, SignatureError

MAX_AGE = 300.0
REFETCH_INTERVAL = 30.0
EXPIRY = 600.0


def jwks(*members: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(members)}).encode()


def snapshot(*names: str, version: int = 1) -> KeySnapshot:
    return KeySnapshot(version=version, keys=parse_jwks(jwks(*(signer(n).jwk() for n in names))))


def token_for(name: str, header: dict[str, Any] | None = None) -> ParsedJWS:
    base = {"alg": "RS256", "kid": name}
    return parse_compact(compact(base | (header or {}), b"{}", signer(name)), ("RS256",))


def new_state() -> KeyState:
    return KeyState(
        max_age=timedelta(seconds=MAX_AGE),
        refetch_interval=timedelta(seconds=REFETCH_INTERVAL),
        expiry=timedelta(seconds=EXPIRY),
    )


def keys_of(*names: str) -> tuple[SigningKey, ...]:
    return snapshot(*names).keys


def test_jwks_with_signature_keys_is_parsed() -> None:
    keys = parse_jwks(jwks(signer("key-1").jwk(), signer("key-2").jwk()))
    assert [(key.key_id, key.algorithm) for key in keys] == [("key-1", "RS256"), ("key-2", "RS256")]


def test_key_without_use_alg_or_kid_is_accepted() -> None:
    member = {k: v for k, v in signer("key-1").jwk().items() if k not in ("use", "alg", "kid")}
    assert [(key.key_id, key.algorithm) for key in parse_jwks(jwks(member))] == [(None, None)]


def test_encryption_key_is_skipped() -> None:
    encryption = signer("key-2").jwk() | {"use": "enc"}
    assert [key.key_id for key in parse_jwks(jwks(signer("key-1").jwk(), encryption))] == ["key-1"]


def test_non_rsa_key_is_skipped() -> None:
    other = {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "ec"}
    assert [key.key_id for key in parse_jwks(jwks(signer("key-1").jwk(), other))] == ["key-1"]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"[]",
        b'{"keys":{}}',
        b'{"keys":[]}',
        b'{"other":1}',
        b'{"keys":[7]}',
        b'{"keys":[{"kty":"RSA","use":"enc"}]}',
        b'{"keys":[{"kty":"RSA","n":"AQAB"}]}',
        b'{"keys":[{"kty":"RSA","n":7,"e":"AQAB"}]}',
        b'{"keys":[{"kty":"RSA","n":"***","e":"AQAB"}]}',
        jwks(signer("key-1").jwk() | {"kid": 7}),
        jwks(signer("key-1").jwk() | {"alg": 7}),
        jwks(signer("key-1").jwk() | {"n": "AQAB"}),
        json.dumps({"keys": [signer("key-1").jwk()]}).replace("}]", ',"x":NaN}]').encode(),
    ],
)
def test_unusable_key_set_is_refused(body: bytes) -> None:
    with pytest.raises(KeysUnavailableError):
        parse_jwks(body)


def test_one_unparseable_key_refuses_the_whole_set() -> None:
    broken = signer("key-2").jwk() | {"n": "***"}
    with pytest.raises(KeysUnavailableError):
        parse_jwks(jwks(signer("key-1").jwk(), broken))


def test_snapshot_returns_the_payload_of_a_verified_token() -> None:
    assert snapshot("key-1").verify(token_for("key-1")) == b"{}"


def test_kid_selects_among_several_keys() -> None:
    assert snapshot("key-1", "key-2").verify(token_for("key-2")) == b"{}"


def test_unknown_kid_is_reported_as_such() -> None:
    with pytest.raises(SignatureError) as caught:
        snapshot("key-1").verify(token_for("key-2"))
    assert caught.value.reason == "unknown_kid"


def test_token_without_kid_verifies_when_the_set_has_one_key() -> None:
    parsed = parse_compact(compact({"alg": "RS256"}, b"{}", signer("key-1")), ("RS256",))
    assert snapshot("key-1").verify(parsed) == b"{}"


def test_token_without_kid_has_no_candidate_when_the_set_has_several_keys() -> None:
    parsed = parse_compact(compact({"alg": "RS256"}, b"{}", signer("key-1")), ("RS256",))
    with pytest.raises(SignatureError) as caught:
        snapshot("key-1", "key-2").verify(parsed)
    assert caught.value.reason == "unknown_kid"


def test_signature_by_another_key_under_a_known_kid_is_a_bad_signature() -> None:
    forged = parse_compact(
        compact({"alg": "RS256", "kid": "key-1"}, b"{}", signer("key-2")), ("RS256",)
    )
    with pytest.raises(SignatureError) as caught:
        snapshot("key-1").verify(forged)
    assert caught.value.reason == "bad_signature"


def test_key_whose_alg_differs_from_the_token_is_not_used() -> None:
    member = signer("key-1").jwk() | {"alg": "RS512"}
    held = KeySnapshot(version=1, keys=parse_jwks(jwks(member)))
    with pytest.raises(SignatureError) as caught:
        held.verify(token_for("key-1"))
    assert caught.value.reason == "bad_signature"


def test_crit_header_is_a_bad_signature() -> None:
    with pytest.raises(SignatureError) as caught:
        snapshot("key-1").verify(token_for("key-1", {"crit": ["x"], "x": 1}))
    assert caught.value.reason == "bad_signature"


def test_state_without_a_load_is_not_fresh_and_holds_nothing() -> None:
    state = new_state()
    assert not state.is_fresh(0)
    with pytest.raises(KeysUnavailableError):
        state.held(0)


def test_loaded_keys_are_fresh_until_max_age() -> None:
    state = new_state()
    state.record_success(keys_of("key-1"), 100)
    assert state.is_fresh(100 + MAX_AGE - 0.001)
    assert not state.is_fresh(100 + MAX_AGE)


def test_stale_keys_are_still_held_until_expiry() -> None:
    state = new_state()
    loaded = state.record_success(keys_of("key-1"), 100)
    assert state.held(100 + EXPIRY - 0.001) is loaded
    with pytest.raises(KeysUnavailableError):
        state.held(100 + EXPIRY)


def test_each_success_bumps_the_version() -> None:
    state = new_state()
    first = state.record_success(keys_of("key-1"), 0)
    second = state.record_success(keys_of("key-2"), 1)
    assert (first.version, second.version) == (1, 2)


def test_failed_attempt_blocks_another_until_the_refetch_interval() -> None:
    state = new_state()
    state.record_failure(100, KeysUnavailableError(detail="down"))
    assert not state.may_attempt(100 + REFETCH_INTERVAL - 0.001)
    assert state.may_attempt(100 + REFETCH_INTERVAL)


def test_first_attempt_is_always_allowed() -> None:
    assert new_state().may_attempt(0)


def test_refetch_is_refused_when_a_newer_version_is_already_held() -> None:
    state = new_state()
    state.record_success(keys_of("key-1"), 0)
    state.record_success(keys_of("key-2"), 1)
    assert not state.may_refetch(1, 1000)
    assert state.may_refetch(2, 1000)


def test_refetch_is_rate_limited_after_a_load() -> None:
    state = new_state()
    state.record_success(keys_of("key-1"), 0)
    assert not state.may_refetch(1, REFETCH_INTERVAL - 0.001)
    assert state.may_refetch(1, REFETCH_INTERVAL)


def test_refetched_after_a_failed_load_raises_that_failure() -> None:
    state = new_state()
    state.record_success(keys_of("key-1"), 0)
    state.record_failure(40, KeysUnavailableError(detail="down"))
    with pytest.raises(KeysUnavailableError, match="down"):
        state.refetched(1)


def test_refetched_without_failure_returns_the_held_snapshot() -> None:
    state = new_state()
    loaded = state.record_success(keys_of("key-1"), 0)
    assert state.refetched(1) is loaded


def test_success_clears_the_last_failure() -> None:
    state = new_state()
    state.record_failure(0, KeysUnavailableError(detail="down"))
    loaded = state.record_success(keys_of("key-1"), 40)
    assert state.refetched(0) is loaded


@pytest.mark.parametrize(
    "outcome",
    [
        OSError("refused"),
        FetchResponse(503, b""),
        FetchResponse(200, b"junk"),
        FetchResponse(200, b" " * (1 << 20 | 1)),
    ],
)
def test_unusable_download_is_recorded_as_a_failure(outcome: FetchResponse | OSError) -> None:
    state = new_state()
    state.record_response(outcome, 0)
    with pytest.raises(KeysUnavailableError):
        state.held(0)


def test_usable_download_is_recorded_as_a_success() -> None:
    state = new_state()
    state.record_response(FetchResponse(200, jwks(signer("key-1").jwk())), 0)
    assert state.held(0).version == 1
