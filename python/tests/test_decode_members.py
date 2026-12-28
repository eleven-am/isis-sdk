"""Claim member decoding (rules D1 to D6)."""

from __future__ import annotations

from typing import Any

import pytest

from _claims import at, build, refused, user_payload
from isis_sdk._decode import decode_claims
from isis_sdk.caller import Person


@pytest.mark.parametrize("name", ["sub", "credential", "client_id", "subject_type", "jti"])
def test_strict_text_claim_of_wrong_type_is_malformed(name: str) -> None:
    with refused():
        decode_claims(user_payload(**{name: 5}))


@pytest.mark.parametrize("name", ["service_name", "service_slug", "owner_id", "acr"])
def test_strict_service_and_acr_claims_of_wrong_type_are_malformed(name: str) -> None:
    with refused():
        decode_claims(user_payload(**{name: ["x"]}))


def test_null_strict_text_claim_reads_as_empty() -> None:
    decoded = decode_claims(user_payload(client_id=None, acr=None))
    assert (decoded.client_id, decoded.acr) == ("", "")


@pytest.mark.parametrize("name", ["email", "name", "given_name", "family_name", "picture"])
def test_lenient_profile_claim_of_wrong_type_reads_as_empty(name: str) -> None:
    assert build(user_payload(**{name: 7})).person is None


def test_profile_claims_fill_the_person() -> None:
    caller = build(
        user_payload(
            email="a@b.test",
            email_verified=True,
            name="Ada Lovelace",
            given_name="Ada",
            family_name="Lovelace",
            picture="https://p.test/a.png",
        )
    )
    assert caller.person == Person(
        email="a@b.test",
        email_verified=True,
        name="Ada Lovelace",
        given_name="Ada",
        family_name="Lovelace",
        picture="https://p.test/a.png",
    )


@pytest.mark.parametrize(
    ("value", "want"),
    [(True, True), ("true", True), (False, False), ("false", False), (None, False)],
)
def test_email_verified_accepts_boolean_forms(value: Any, want: bool) -> None:
    caller = build(user_payload(email="a@b.test", email_verified=value))
    assert caller.person is not None
    assert caller.person.email_verified is want


@pytest.mark.parametrize("value", [1, 0, "yes", "TRUE", [], {}])
def test_email_verified_of_other_shape_is_malformed(value: Any) -> None:
    with refused():
        decode_claims(user_payload(email_verified=value))


def test_person_is_none_when_every_profile_member_is_empty() -> None:
    assert build(user_payload()).person is None


def test_person_with_only_email_verified_is_kept() -> None:
    assert build(user_payload(email_verified=True)).person == Person(email_verified=True)


def test_actor_is_the_act_subject() -> None:
    assert build(user_payload(act={"sub": "agent-1"})).actor == "agent-1"


@pytest.mark.parametrize("value", ["agent", ["x"], 3])
def test_act_that_is_not_an_object_is_malformed(value: Any) -> None:
    with refused():
        decode_claims(user_payload(act=value))


def test_act_subject_of_wrong_type_is_malformed() -> None:
    with refused():
        decode_claims(user_payload(act={"sub": 1}))


def test_null_act_means_no_actor() -> None:
    assert build(user_payload(act=None)).actor == ""


def test_cnf_jkt_is_the_thumbprint() -> None:
    assert decode_claims(user_payload(cnf={"jkt": "abc"})).thumbprint == "abc"


@pytest.mark.parametrize("value", [{}, {"jkt": ""}, {"jkt": None}, {"jkt": 4}, "x", []])
def test_cnf_without_a_string_jkt_is_malformed(value: Any) -> None:
    with refused():
        decode_claims(user_payload(cnf=value))


def test_absent_or_null_cnf_has_no_thumbprint() -> None:
    assert decode_claims(user_payload()).thumbprint == ""
    assert decode_claims(user_payload(cnf=None)).thumbprint == ""


def test_htm_and_htu_are_strings_or_none() -> None:
    decoded = decode_claims(user_payload(htm="GET", htu=None))
    assert (decoded.htm, decoded.htu) == ("GET", None)


@pytest.mark.parametrize("name", ["htm", "htu"])
def test_htm_and_htu_of_wrong_type_are_malformed(name: str) -> None:
    with refused():
        decode_claims(user_payload(**{name: 1}))


@pytest.mark.parametrize("name", ["nonce", "at_hash", "c_hash"])
def test_id_token_members_are_noticed_even_when_null(name: str) -> None:
    assert decode_claims(user_payload(**{name: None})).carries_id_token_claims
    assert decode_claims(user_payload(**{name: "x"})).carries_id_token_claims


def test_payload_without_id_token_members_does_not_carry_them() -> None:
    assert not decode_claims(user_payload()).carries_id_token_claims


def test_groups_absent_or_null_are_unstated() -> None:
    for payload in (user_payload(), user_payload(groups=None)):
        caller = build(payload)
        assert (caller.groups, caller.groups_stated) == ((), False)


def test_groups_empty_list_is_stated() -> None:
    caller = build(user_payload(groups=[]))
    assert (caller.groups, caller.groups_stated) == ((), True)


def test_groups_list_is_kept_in_order() -> None:
    caller = build(user_payload(groups=["b", "a"]))
    assert caller.groups == ("b", "a")
    assert caller.has_group("a")


@pytest.mark.parametrize("value", ["admins", ["a", None], ["a", 1], {"a": 1}, 3])
def test_groups_that_are_not_a_list_of_strings_are_malformed(value: Any) -> None:
    with refused():
        decode_claims(user_payload(groups=value))


def test_auth_time_is_read_and_truncated() -> None:
    assert build(user_payload(auth_time=1893456000.9)).auth_time == at(1893456000)


@pytest.mark.parametrize("payload", [{}, {"auth_time": 0}, {"auth_time": 0.5}])
def test_auth_time_absent_or_zero_is_none(payload: dict[str, Any]) -> None:
    assert build(user_payload(**payload)).auth_time is None


@pytest.mark.parametrize("value", [None, "1", True, [], float("inf")])
def test_auth_time_that_is_not_a_finite_number_is_malformed(value: Any) -> None:
    with refused():
        decode_claims(user_payload(auth_time=value))
