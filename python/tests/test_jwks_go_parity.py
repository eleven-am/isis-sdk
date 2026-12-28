"""Key sets that go-jose accepts or refuses, and how the SDK treats each."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from _jwkfixtures import certificate_of, ec_member, okp_member
from _tokens import signer
from isis_sdk._jwks import parse_jwks
from isis_sdk._jws import encode_segment
from isis_sdk.errors import KeysUnavailableError

ML_DSA_PUBLIC_KEY_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
INT64_LIMIT = 1 << 63
BITS_PER_BYTE = 8
ED25519_LOW_ORDER_POINT = bytes([1]) + bytes(31)


def document(*members: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(members)}).encode()


def good() -> dict[str, Any]:
    return signer("key-1").jwk()


def akp(alg: str = "ML-DSA-44", size: int | None = None) -> dict[str, Any]:
    pub = bytes(size or ML_DSA_PUBLIC_KEY_BYTES.get(alg, ML_DSA_PUBLIC_KEY_BYTES["ML-DSA-44"]))
    return {"kty": "AKP", "alg": alg, "kid": "pq", "pub": encode_segment(pub)}


def held_flags(body: bytes) -> list[tuple[str | None, bool]]:
    return [(key.key_id, key.public_key is not None) for key in parse_jwks(body)]


def refused(body: bytes) -> None:
    with pytest.raises(KeysUnavailableError):
        parse_jwks(body)


@pytest.mark.parametrize("alg", sorted(ML_DSA_PUBLIC_KEY_BYTES))
def test_a_well_formed_akp_key_is_held_but_never_verifies(alg: str) -> None:
    assert held_flags(document(good(), akp(alg))) == [("key-1", True), ("pq", False)]


@pytest.mark.parametrize(
    "member",
    [
        akp("ML-DSA-44", size=1311),
        akp("ML-DSA-65", size=1312),
        akp("RS256"),
        {k: v for k, v in akp().items() if k != "alg"},
        {k: v for k, v in akp().items() if k != "pub"},
        akp() | {"priv": encode_segment(bytes(32))},
        {"kty": "PQ", "alg": "ML-DSA-44"},
    ],
)
def test_an_akp_key_go_jose_refuses_refuses_the_set(member: dict[str, Any]) -> None:
    refused(document(good(), member))


def rsa_with(n: int, e: int) -> dict[str, Any]:
    def segment(value: int) -> str:
        return encode_segment(value.to_bytes(-(-value.bit_length() // BITS_PER_BYTE), "big"))

    return {"kty": "RSA", "kid": "odd", "n": segment(n), "e": segment(e)}


@pytest.mark.parametrize(
    "member",
    [
        rsa_with(1 << 2047 | 1, 2),
        rsa_with(1 << 2047 | 1, 65536),
        rsa_with(65537, 65537),
        rsa_with(0, 3) | {"n": ""},
        rsa_with(65535, 65537),
    ],
)
def test_rsa_numbers_go_jose_holds_but_cryptography_rejects_are_held_never_verifying(
    member: dict[str, Any],
) -> None:
    assert held_flags(document(good(), member)) == [("key-1", True), ("odd", False)]


@pytest.mark.parametrize(
    "member",
    [
        rsa_with(1 << 2047 | 1, INT64_LIMIT),
        rsa_with(1 << 2047 | 1, 1),
        rsa_with(1 << 2047 | 1, 3) | {"e": ""},
    ],
)
def test_rsa_numbers_go_jose_refuses_refuse_the_set(member: dict[str, Any]) -> None:
    refused(document(good(), member))


def with_line_break(value: str, character: str) -> str:
    return value[:2] + character + value[2:]


@pytest.mark.parametrize("character", ["\n", "\r\n"])
@pytest.mark.parametrize("name", ["n", "e"])
def test_line_breaks_inside_a_key_number_are_skipped_as_go_does(character: str, name: str) -> None:
    member = good() | {name: with_line_break(good()[name], character)}
    assert held_flags(document(member)) == [("key-1", True)]


def test_line_breaks_inside_a_certificate_are_skipped_as_go_does() -> None:
    encoded = base64.b64encode(certificate_of()).decode()
    chunks = "\r\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64))
    assert held_flags(document(good() | {"x5c": [chunks]})) == [("key-1", True)]


@pytest.mark.parametrize("trailer", [b" xyz", b"{", b'{"keys":[]}', b"\n\n"])
def test_data_after_the_key_set_is_ignored_as_go_does(trailer: bytes) -> None:
    assert held_flags(document(good()) + trailer) == [("key-1", True)]


def test_a_repeated_keys_member_is_not_refused_and_the_last_one_counts() -> None:
    one = json.dumps(good())
    assert held_flags(f'{{"keys":[],"keys":[{one}]}}'.encode()) == [("key-1", True)]


def test_a_duplicate_member_inside_a_key_refuses_the_set() -> None:
    refused(json.dumps({"keys": [good()]}).replace('"kid"', '"kid": "x", "kid"', 1).encode())


def test_a_duplicate_member_nested_in_an_unknown_member_is_accepted_as_go_does() -> None:
    body = json.dumps({"keys": [good() | {"extra": 1}]}).replace(
        '"extra": 1', '"extra": {"a":1,"a":2}'
    )
    assert held_flags(body.encode()) == [("key-1", True)]


@pytest.mark.parametrize("kind", ["rsa", "ec", "okp"])
@pytest.mark.parametrize("private", ["AQ", ""])
def test_a_private_d_member_refuses_the_set(kind: str, private: str) -> None:
    member = {"rsa": good(), "ec": ec_member("ec"), "okp": okp_member("okp")}[kind]
    refused(document(member | {"d": private}))


def test_a_null_d_member_is_no_private_key() -> None:
    assert held_flags(document(good() | {"d": None})) == [("key-1", True)]


def test_an_ed25519_low_order_point_refuses_the_set() -> None:
    member = {"kty": "OKP", "crv": "Ed25519", "x": encode_segment(ED25519_LOW_ORDER_POINT)}
    refused(document(good(), member))


@pytest.mark.parametrize("name", ["use", "kty", "kid", "crv", "alg", "x5u", "x5t", "x5t#S256"])
@pytest.mark.parametrize("value", [7, True, ["a"]])
def test_a_non_string_text_member_refuses_the_set(name: str, value: Any) -> None:
    refused(document(good() | {name: value}))


@pytest.mark.parametrize("name", ["x", "y", "d", "p", "dp", "pub", "k"])
@pytest.mark.parametrize("value", [7, "***"])
def test_an_unreadable_binary_member_refuses_the_set_whatever_the_key_type(
    name: str, value: Any
) -> None:
    refused(document(good() | {name: value}))


@pytest.mark.parametrize(
    "x5u",
    [
        "%zz",
        "http://[::1",
        ":foo",
        "1a:b",
        "http://h:9x/",
        "http://h/%zz",
        "http://h%zz/",
        "http://h/#%zz",
        "http://h/\x01",
        "http://h/\x7f",
    ],
)
def test_an_x5u_that_go_cannot_parse_refuses_the_set(x5u: str) -> None:
    refused(document(good() | {"x5u": x5u}))


@pytest.mark.parametrize(
    "x5u",
    [
        "https://h/c.pem",
        "a b",
        "http://h/?%zz",
        "http://h/#\x01",
        "rel/c.pem",
        "",
        "http://h:99999/",
    ],
)
def test_an_x5u_that_go_parses_is_accepted(x5u: str) -> None:
    assert held_flags(document(good() | {"x5u": x5u})) == [("key-1", True)]
