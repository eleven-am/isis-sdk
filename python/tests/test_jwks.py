"""JWKS parsing: which documents are accepted, and which refuse the whole key set."""

from __future__ import annotations

import json
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from _tokens import compact, signer
from isis_sdk._jwks import parse_jwks
from isis_sdk._jws import encode_segment, parse_compact
from isis_sdk._keys import KeySnapshot
from isis_sdk.errors import KeysUnavailableError, SignatureError

WEAK_MODULUS_BITS = 512


def jwks(*members: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(members)}).encode()


def test_jwks_with_signature_keys_is_parsed() -> None:
    keys = parse_jwks(jwks(signer("key-1").jwk(), signer("key-2").jwk()))
    assert [(key.key_id, key.algorithm) for key in keys] == [("key-1", "RS256"), ("key-2", "RS256")]


def test_key_without_use_alg_or_kid_is_accepted() -> None:
    member = {k: v for k, v in signer("key-1").jwk().items() if k not in ("use", "alg", "kid")}
    assert [(key.key_id, key.algorithm) for key in parse_jwks(jwks(member))] == [(None, None)]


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


def ec_member(kid: str) -> dict[str, Any]:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": encode_segment(numbers.x.to_bytes(32, "big")),
        "y": encode_segment(numbers.y.to_bytes(32, "big")),
    }


def okp_member(kid: str) -> dict[str, Any]:
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": encode_segment(raw)}


def test_well_formed_ec_and_okp_keys_are_held_but_cannot_verify() -> None:
    keys = parse_jwks(jwks(signer("key-1").jwk(), ec_member("ec"), okp_member("okp")))
    assert [(key.key_id, key.public_key is not None) for key in keys] == [
        ("key-1", True),
        ("ec", False),
        ("okp", False),
    ]


def test_encryption_key_is_held_but_cannot_verify() -> None:
    encryption = signer("key-2").jwk() | {"use": "enc"}
    keys = parse_jwks(jwks(signer("key-1").jwk(), encryption))
    assert [(key.key_id, key.public_key is not None) for key in keys] == [
        ("key-1", True),
        ("key-2", False),
    ]


@pytest.mark.parametrize(
    "member",
    [
        {"kty": "FOO", "kid": "x"},
        {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "off-curve"},
        {"kty": "EC", "crv": "P-999", "x": "AA", "y": "AA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AA"},
        {"kid": "no-kty"},
    ],
)
def test_a_key_of_any_type_that_cannot_be_parsed_refuses_the_whole_set(
    member: dict[str, Any],
) -> None:
    with pytest.raises(KeysUnavailableError):
        parse_jwks(jwks(signer("key-1").jwk(), member))


@pytest.mark.parametrize("field", ["n", "e"])
@pytest.mark.parametrize("junk", ["AQ!AB", "AQ+B", "AQ/B", "AQAB=", "A"])
def test_key_numbers_outside_unpadded_base64url_refuse_the_set(field: str, junk: str) -> None:
    with pytest.raises(KeysUnavailableError):
        parse_jwks(jwks(signer("key-1").jwk() | {field: junk}))


def test_rsa_key_under_1024_bits_refuses_the_set() -> None:
    weak_modulus = (1 << (WEAK_MODULUS_BITS - 1)) | 0xFFFFFFFFFFFFFFFF
    weak = {"kty": "RSA", "n": encode_segment(weak_modulus.to_bytes(64, "big")), "e": "AQAB"}
    with pytest.raises(KeysUnavailableError):
        parse_jwks(jwks(signer("key-1").jwk(), weak))


def test_an_empty_alg_is_the_same_as_none() -> None:
    (key,) = parse_jwks(jwks(signer("key-1").jwk() | {"alg": ""}))
    assert key.algorithm is None


def snapshot_of(*members: dict[str, Any]) -> KeySnapshot:
    return KeySnapshot(version=1, keys=parse_jwks(jwks(*members)))


def kidless_token() -> Any:
    return parse_compact(compact({"alg": "RS256"}, b"{}", signer("key-1")), ("RS256",))


def reason_of_verifying(held: KeySnapshot, parsed: Any) -> str:
    with pytest.raises(SignatureError) as caught:
        held.verify(parsed)
    return caught.value.reason


def test_a_token_without_kid_needs_exactly_one_key_of_any_type() -> None:
    held = snapshot_of(signer("key-1").jwk(), ec_member("ec"))
    assert reason_of_verifying(held, kidless_token()) == "unknown_kid"


def test_an_encryption_key_counts_towards_the_one_key_rule() -> None:
    held = snapshot_of(signer("key-1").jwk(), signer("key-2").jwk() | {"use": "enc"})
    assert reason_of_verifying(held, kidless_token()) == "unknown_kid"


def test_a_lone_non_rsa_key_is_a_candidate_that_never_verifies() -> None:
    assert reason_of_verifying(snapshot_of(ec_member("ec")), kidless_token()) == "bad_signature"


def test_a_kid_that_names_a_non_rsa_key_is_a_bad_signature() -> None:
    held = snapshot_of(signer("key-1").jwk(), ec_member("ec"))
    parsed = parse_compact(
        compact({"alg": "RS256", "kid": "ec"}, b"{}", signer("key-1")), ("RS256",)
    )
    assert reason_of_verifying(held, parsed) == "bad_signature"


def test_a_key_with_an_empty_alg_verifies() -> None:
    held = snapshot_of(signer("key-1").jwk() | {"alg": ""})
    parsed = parse_compact(
        compact({"alg": "RS256", "kid": "key-1"}, b"{}", signer("key-1")), ("RS256",)
    )
    assert held.verify(parsed) == b"{}"
