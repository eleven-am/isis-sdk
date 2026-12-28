"""Compact JWS parsing, type checks and RS256 signature verification."""

from __future__ import annotations

import json
from typing import Any

import pytest

from _tokens import compact, signer
from isis_sdk._jws import (
    ALGORITHM_RS256,
    ParsedJWS,
    encode_segment,
    parse_compact,
    require_type,
    signature_matches,
)
from isis_sdk.errors import DisallowedAlgorithmError, MalformedError, WrongTypeError

ALGORITHMS = (ALGORITHM_RS256,)
PAYLOAD = b'{"sub":"x"}'


def token(header: dict[str, Any] | None = None, *, signed: bool = True) -> str:
    base = {"alg": "RS256", "typ": "at+jwt", "kid": "key-1"}
    return compact(base if header is None else header, PAYLOAD, signer("key-1") if signed else None)


def with_header(raw_header: bytes) -> str:
    _, payload, signature = token().split(".")
    return f"{encode_segment(raw_header)}.{payload}.{signature}"


def parsed(header: dict[str, Any] | None = None) -> ParsedJWS:
    return parse_compact(token(header), ALGORITHMS)


def test_well_formed_token_parses_into_its_parts() -> None:
    result = parsed()
    assert (result.algorithm, result.key_id, result.token_type, result.payload) == (
        "RS256",
        "key-1",
        "at+jwt",
        PAYLOAD,
    )


@pytest.mark.parametrize("raw", ["", "a.b", "a.b.c.d", "...."])
def test_wrong_segment_count_is_malformed(raw: str) -> None:
    with pytest.raises(MalformedError):
        parse_compact(raw, ALGORITHMS)


@pytest.mark.parametrize("bad_segment", ["ab+/", "ab==", "a b", "aébc", "abcde"])
def test_segment_outside_unpadded_base64url_is_malformed(bad_segment: str) -> None:
    head, payload, signature = token().split(".")
    with pytest.raises(MalformedError):
        parse_compact(f"{head}.{bad_segment}.{signature}", ALGORITHMS)
    assert payload


@pytest.mark.parametrize(
    "raw_header", [b"nope", b"[1]", b'{"alg":"\xff"}', b'{"alg":"RS256","x":NaN}']
)
def test_header_that_is_not_a_strict_json_object_is_malformed(raw_header: bytes) -> None:
    with pytest.raises(MalformedError):
        parse_compact(with_header(raw_header), ALGORITHMS)


def test_non_string_kid_is_malformed() -> None:
    with pytest.raises(MalformedError):
        parsed({"alg": "RS256", "kid": 7})


def test_empty_kid_counts_as_no_kid() -> None:
    assert parsed({"alg": "RS256", "kid": ""}).key_id is None


@pytest.mark.parametrize("algorithm", ["none", "HS256", "RS512", "rs256", "", 7, None])
def test_algorithm_other_than_rs256_is_disallowed(algorithm: object) -> None:
    with pytest.raises(DisallowedAlgorithmError):
        parsed({"alg": algorithm, "typ": "at+jwt"})


def test_missing_algorithm_is_disallowed() -> None:
    with pytest.raises(DisallowedAlgorithmError):
        parsed({"typ": "at+jwt"})


def test_unsigned_token_with_alg_none_is_disallowed_before_its_type_is_read() -> None:
    with pytest.raises(DisallowedAlgorithmError):
        parse_compact(token({"alg": "none", "typ": "wrong"}, signed=False), ALGORITHMS)


def test_matching_type_is_accepted() -> None:
    require_type(parsed(), "at+jwt")


@pytest.mark.parametrize("header_type", ["AT+JWT", "JWT", "application/at+jwt", "", 7, None])
def test_type_that_differs_in_any_way_is_wrong(header_type: object) -> None:
    with pytest.raises(WrongTypeError):
        require_type(parsed({"alg": "RS256", "typ": header_type}), "at+jwt")


def test_missing_type_is_wrong() -> None:
    with pytest.raises(WrongTypeError):
        require_type(parsed({"alg": "RS256"}), "at+jwt")


def test_signature_by_the_matching_key_verifies() -> None:
    assert signature_matches(signer("key-1").private_key.public_key(), parsed())


def test_signature_by_another_key_does_not_verify() -> None:
    assert not signature_matches(signer("key-2").private_key.public_key(), parsed())


def test_tampered_payload_does_not_verify() -> None:
    head, _, signature = token().split(".")
    other_payload = encode_segment(b'{"sub":"y"}')
    tampered = parse_compact(f"{head}.{other_payload}.{signature}", ALGORITHMS)
    assert not signature_matches(signer("key-1").private_key.public_key(), tampered)


def test_token_with_a_crit_header_never_verifies() -> None:
    critical = parsed({"alg": "RS256", "kid": "key-1", "crit": ["exp"], "exp": 1})
    assert not signature_matches(signer("key-1").private_key.public_key(), critical)


def test_header_is_kept_as_decoded() -> None:
    assert json.loads(json.dumps(parsed().header))["alg"] == "RS256"
