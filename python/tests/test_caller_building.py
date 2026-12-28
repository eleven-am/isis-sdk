"""Caller building (rules C1 to C7)."""

from __future__ import annotations

from typing import Any

import pytest

from _claims import at, build, refused, user_payload
from isis_sdk.caller import Credential, Service, SubjectKind


@pytest.mark.parametrize("claim", ["auth_time", "exp"])
def test_time_claim_after_year_9999_is_refused_where_go_accepts(claim: str) -> None:
    """Python cannot hold the instant, so it refuses where Go accepts (documented deviation)."""
    with refused():
        build(user_payload(**{claim: 10**15}))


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
    with refused():
        build(user_payload(subject_type=value))


def test_subject_type_absent_is_malformed() -> None:
    payload = user_payload()
    del payload["subject_type"]
    with refused():
        build(payload)


@pytest.mark.parametrize("value", ["session", "user_key", "oauth"])
def test_each_credential_is_accepted(value: str) -> None:
    assert build(user_payload(credential=value)).credential == Credential(value)


def test_unknown_credential_is_malformed_even_with_a_fallback() -> None:
    with refused():
        build(user_payload(credential="cookie"), Credential.OAUTH)


def test_missing_credential_is_malformed_without_a_fallback() -> None:
    payload = user_payload()
    del payload["credential"]
    with refused():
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
    with refused():
        build(user_payload(sub=value))


def test_amr_absent_or_null_is_none() -> None:
    assert build(user_payload()).amr is None
    assert build(user_payload(amr=None)).amr is None


def test_amr_list_is_kept_and_empty_list_is_not_none() -> None:
    assert build(user_payload(amr=["pwd", "otp"])).amr == ("pwd", "otp")
    assert build(user_payload(amr=[])).amr == ()


@pytest.mark.parametrize("value", ["pwd", ["pwd", 1], ["pwd", None], {"a": 1}, 4])
def test_amr_that_is_not_a_list_of_strings_is_malformed(value: Any) -> None:
    with refused():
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
    with refused():
        build(user_payload(credential_exp=value))


@pytest.mark.parametrize("value", ["1893456000", None, True, [1], {}])
def test_credential_exp_that_is_not_a_number_is_malformed(value: Any) -> None:
    with refused():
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
