"""Claim decoding (rules D1 to D6) and Caller building (rules C1 to C7)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from isis_sdk._decode import caller_from, decode_claims, split_fields, trim_space
from isis_sdk.caller import Caller, Credential, Person, Service, SubjectKind
from isis_sdk.errors import MalformedError

NO_FALLBACK = None


def user_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "sub": "user-1",
        "subject_type": "user",
        "credential": "session",
        "jti": "token-1",
        "exp": 1893456000,
    }
    payload.update(overrides)
    return payload


def build(payload: dict[str, Any], fallback: Credential | None = NO_FALLBACK) -> Caller:
    return caller_from(decode_claims(payload), fallback)


def at(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, UTC)


@pytest.mark.parametrize("name", ["sub", "credential", "client_id", "subject_type", "jti"])
def test_strict_text_claim_of_wrong_type_is_malformed(name: str) -> None:
    with pytest.raises(MalformedError):
        decode_claims(user_payload(**{name: 5}))


@pytest.mark.parametrize("name", ["service_name", "service_slug", "owner_id", "acr"])
def test_strict_service_and_acr_claims_of_wrong_type_are_malformed(name: str) -> None:
    with pytest.raises(MalformedError):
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
    with pytest.raises(MalformedError):
        decode_claims(user_payload(email_verified=value))


def test_person_is_none_when_every_profile_member_is_empty() -> None:
    assert build(user_payload()).person is None


def test_person_with_only_email_verified_is_kept() -> None:
    assert build(user_payload(email_verified=True)).person == Person(email_verified=True)


def test_actor_is_the_act_subject() -> None:
    assert build(user_payload(act={"sub": "agent-1"})).actor == "agent-1"


@pytest.mark.parametrize("value", ["agent", ["x"], 3])
def test_act_that_is_not_an_object_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        decode_claims(user_payload(act=value))


def test_act_subject_of_wrong_type_is_malformed() -> None:
    with pytest.raises(MalformedError):
        decode_claims(user_payload(act={"sub": 1}))


def test_null_act_means_no_actor() -> None:
    assert build(user_payload(act=None)).actor == ""


def test_cnf_jkt_is_the_thumbprint() -> None:
    assert decode_claims(user_payload(cnf={"jkt": "abc"})).thumbprint == "abc"


@pytest.mark.parametrize("value", [{}, {"jkt": ""}, {"jkt": None}, {"jkt": 4}, "x", []])
def test_cnf_without_a_string_jkt_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        decode_claims(user_payload(cnf=value))


def test_absent_or_null_cnf_has_no_thumbprint() -> None:
    assert decode_claims(user_payload()).thumbprint == ""
    assert decode_claims(user_payload(cnf=None)).thumbprint == ""


def test_htm_and_htu_are_strings_or_none() -> None:
    decoded = decode_claims(user_payload(htm="GET", htu=None))
    assert (decoded.htm, decoded.htu) == ("GET", None)


@pytest.mark.parametrize("name", ["htm", "htu"])
def test_htm_and_htu_of_wrong_type_are_malformed(name: str) -> None:
    with pytest.raises(MalformedError):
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
    with pytest.raises(MalformedError):
        decode_claims(user_payload(groups=value))


def test_auth_time_is_read_and_truncated() -> None:
    assert build(user_payload(auth_time=1893456000.9)).auth_time == at(1893456000)


@pytest.mark.parametrize("payload", [{}, {"auth_time": 0}, {"auth_time": 0.5}])
def test_auth_time_absent_or_zero_is_none(payload: dict[str, Any]) -> None:
    assert build(user_payload(**payload)).auth_time is None


@pytest.mark.parametrize("value", [None, "1", True, [], float("inf")])
def test_auth_time_that_is_not_a_finite_number_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        decode_claims(user_payload(auth_time=value))


def test_auth_time_beyond_the_calendar_is_malformed() -> None:
    with pytest.raises(MalformedError):
        build(user_payload(auth_time=10**15))


def test_expires_comes_from_exp() -> None:
    assert build(user_payload(exp=1893456000)).expires == at(1893456000)


def test_expires_is_none_without_exp() -> None:
    payload = user_payload()
    del payload["exp"]
    assert build(payload).expires is None


def test_subject_kind_credential_and_ids() -> None:
    caller = build(user_payload(client_id="app-1", acr="urn:isis:mfa"))
    assert (caller.subject, caller.kind, caller.credential) == (
        "user-1",
        SubjectKind.USER,
        Credential.SESSION,
    )
    assert (caller.client_id, caller.token_id, caller.acr) == ("app-1", "token-1", "urn:isis:mfa")


@pytest.mark.parametrize("value", [None, "", "robot", "USER"])
def test_subject_type_must_be_user_or_service(value: Any) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(subject_type=value))


def test_subject_type_absent_is_malformed() -> None:
    payload = user_payload()
    del payload["subject_type"]
    with pytest.raises(MalformedError):
        build(payload)


@pytest.mark.parametrize("value", ["session", "user_key", "oauth"])
def test_each_credential_is_accepted(value: str) -> None:
    assert build(user_payload(credential=value)).credential == Credential(value)


def test_unknown_credential_is_malformed_even_with_a_fallback() -> None:
    with pytest.raises(MalformedError):
        build(user_payload(credential="cookie"), Credential.OAUTH)


def test_missing_credential_is_malformed_without_a_fallback() -> None:
    payload = user_payload()
    del payload["credential"]
    with pytest.raises(MalformedError):
        build(payload)


def test_missing_credential_takes_the_fallback() -> None:
    payload = user_payload()
    del payload["credential"]
    assert build(payload, Credential.OAUTH).credential is Credential.OAUTH


def test_explicit_credential_wins_over_the_fallback() -> None:
    assert build(user_payload(credential="user_key"), Credential.OAUTH).credential == (
        Credential.USER_KEY
    )


@pytest.mark.parametrize("value", [None, ""])
def test_empty_subject_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(sub=value))


def test_scope_is_split_into_scopes() -> None:
    caller = build(user_payload(scope="read  write\tadmin:all"))
    assert caller.scopes == ("read", "write", "admin:all")
    assert caller.has_scope("write")
    assert not caller.has_scope("wri")


def test_budget_scopes_are_kept_verbatim() -> None:
    assert build(user_payload(scope="budget:5.00 read")).scopes == ("budget:5.00", "read")


@pytest.mark.parametrize("value", [None, ""])
def test_scope_absent_null_or_empty_is_no_scopes(value: Any) -> None:
    assert build(user_payload(scope=value)).scopes == ()
    assert build(user_payload()).scopes == ()


@pytest.mark.parametrize("value", [["read"], 5, {"a": 1}, True])
def test_scope_that_is_not_a_string_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(scope=value))


def test_scope_does_not_split_on_control_separators() -> None:
    assert build(user_payload(scope="a\x1cb c")).scopes == ("a\x1cb", "c")


GO_SPACE_CODES = (
    0x0B,
    0x0C,
    0x0D,
    0x0A,
    0x85,
    0xA0,
    0x1680,
    0x2003,
    0x200A,
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)
NON_SPACE_CODES = (0x200B, 0xFEFF, 0x1F, 0x180E)


@pytest.mark.parametrize("code", GO_SPACE_CODES)
def test_scope_splits_on_every_go_space(code: int) -> None:
    assert split_fields(f"a{chr(code)}b") == ("a", "b")


@pytest.mark.parametrize("code", NON_SPACE_CODES)
def test_scope_does_not_split_on_non_spaces(code: int) -> None:
    text = f"a{chr(code)}b"
    assert split_fields(text) == (text,)


def test_trim_space_uses_the_same_set() -> None:
    assert trim_space("　 token\xa0\n") == "token"
    assert trim_space("\x1ctoken\x1f") == "\x1ctoken\x1f"


def test_amr_absent_or_null_is_none() -> None:
    assert build(user_payload()).amr is None
    assert build(user_payload(amr=None)).amr is None


def test_amr_list_is_kept_and_empty_list_is_not_none() -> None:
    assert build(user_payload(amr=["pwd", "otp"])).amr == ("pwd", "otp")
    assert build(user_payload(amr=[])).amr == ()


@pytest.mark.parametrize("value", ["pwd", ["pwd", 1], ["pwd", None], {"a": 1}, 4])
def test_amr_that_is_not_a_list_of_strings_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(amr=value))


def test_credential_exp_is_read() -> None:
    assert build(user_payload(credential_exp=1893456000)).credential_expires == at(1893456000)


def test_credential_exp_absent_is_none() -> None:
    assert build(user_payload()).credential_expires is None


def test_credential_exp_float_is_truncated() -> None:
    assert build(user_payload(credential_exp=1893456000.75)).credential_expires == at(1893456000)


@pytest.mark.parametrize("value", [0, 0.5, -0.5])
def test_credential_exp_below_one_second_is_unknown(value: float) -> None:
    assert build(user_payload(credential_exp=value)).credential_expires is None


@pytest.mark.parametrize("value", [-62135596800, 253402300799])
def test_credential_exp_at_the_bounds_is_accepted(value: int) -> None:
    assert build(user_payload(credential_exp=value)).credential_expires is not None


@pytest.mark.parametrize("value", [-62135596801, 253402300800, 10**18, float("inf")])
def test_credential_exp_out_of_range_is_malformed(value: float) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(credential_exp=value))


@pytest.mark.parametrize("value", ["1893456000", None, True, [1], {}])
def test_credential_exp_that_is_not_a_number_is_malformed(value: Any) -> None:
    with pytest.raises(MalformedError):
        build(user_payload(credential_exp=value))


def test_service_caller_always_has_a_service() -> None:
    caller = build({"sub": "svc-1", "subject_type": "service", "credential": "oauth"})
    assert caller.kind is SubjectKind.SERVICE
    assert caller.service == Service()
    assert caller.person is None


def test_service_caller_carries_service_members() -> None:
    caller = build(
        {
            "sub": "svc-1",
            "subject_type": "service",
            "credential": "oauth",
            "service_name": "Indexer",
            "service_slug": "indexer",
            "owner_id": "user-9",
            "email": "ignored@x.test",
        }
    )
    assert caller.service == Service(name="Indexer", slug="indexer", owner_id="user-9")
    assert caller.person is None


def test_user_caller_has_no_service() -> None:
    assert build(user_payload(service_name="x")).service is None


def test_claims_equal_the_payload_and_are_read_only() -> None:
    payload = user_payload(groups=["a"])
    caller = build(payload)
    assert caller.claims == payload
    with pytest.raises(TypeError):
        caller.claims["sub"] = "other"  # type: ignore[index]


def test_claims_are_a_deep_copy() -> None:
    payload = user_payload(groups=["a"], act={"sub": "agent"})
    caller = build(payload)
    payload["groups"].append("b")
    payload["act"]["sub"] = "changed"
    assert caller.claims["groups"] == ["a"]
    assert caller.claims["act"] == {"sub": "agent"}


def test_equal_callers_ignore_claims() -> None:
    first = build(user_payload(extra=1))
    second = build(user_payload(extra=2))
    assert first == second
