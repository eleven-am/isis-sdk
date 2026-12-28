"""Payload parsing, registered-claim typing and the time and audience checks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from isis_sdk._registered import (
    Expectation,
    RegisteredClaims,
    check_registered,
    numeric_date,
    parse_payload,
    refused_from,
    registered_claims,
)
from isis_sdk.errors import (
    AudienceError,
    ExpiredError,
    MalformedError,
    NotYetValidError,
    TokenIssuerError,
)

ISSUER = "https://isis.test"
AUDIENCE = "https://app.test"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
SECOND = timedelta(seconds=1)
MICROSECOND = timedelta(microseconds=1)
LEEWAY = timedelta(seconds=30)
EXPIRES = int(NOW.timestamp()) + 60


def payload(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"iss": ISSUER, "aud": AUDIENCE, "exp": EXPIRES, "iat": EXPIRES - 60}
    base.update(changes)
    return {name: value for name, value in base.items() if value is not Ellipsis}


def claims(**changes: Any) -> RegisteredClaims:
    return registered_claims(payload(**changes))


def check(registered: RegisteredClaims, *, now: datetime = NOW, leeway: timedelta = LEEWAY) -> None:
    check_registered(registered, Expectation(ISSUER, AUDIENCE, leeway), now)


def test_object_payload_is_parsed() -> None:
    assert parse_payload(b'{"a":1}') == {"a": 1}


@pytest.mark.parametrize(
    "raw",
    [
        *(b"[]", b'"x"', b"7", b"null", b"", b"{"),
        *(b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}'),
        *(b'{"a":"\xff"}', b"[" * 100_000),
    ],
)
def test_payload_that_is_not_a_strict_json_object_is_malformed(raw: bytes) -> None:
    with pytest.raises(MalformedError):
        parse_payload(raw)


def test_registered_claims_are_extracted() -> None:
    assert claims(nbf=EXPIRES - 70) == RegisteredClaims(
        issuer=ISSUER,
        audience=(AUDIENCE,),
        expires_at=EXPIRES,
        not_before=EXPIRES - 70,
        issued_at=EXPIRES - 60,
    )


def test_audience_list_is_kept_in_order() -> None:
    assert claims(aud=["a", "b"]).audience == ("a", "b")


def test_absent_audience_is_empty() -> None:
    assert claims(aud=Ellipsis).audience == ()


@pytest.mark.parametrize("audience", [None, 7, [1], ["a", None], {"a": 1}, True])
def test_audience_of_the_wrong_shape_is_malformed(audience: object) -> None:
    with pytest.raises(MalformedError):
        claims(aud=audience)


@pytest.mark.parametrize("name", ["exp", "iat"])
@pytest.mark.parametrize("missing", [Ellipsis, None])
def test_missing_or_null_exp_and_iat_are_malformed(name: str, missing: object) -> None:
    with pytest.raises(MalformedError):
        claims(**{name: missing})


@pytest.mark.parametrize("name", ["exp", "iat", "nbf"])
@pytest.mark.parametrize("value", ["1", True, [1], {"a": 1}, 2**62, -(2**62), 1e300])
def test_time_claim_that_is_not_a_bounded_number_is_malformed(name: str, value: object) -> None:
    with pytest.raises(MalformedError):
        claims(**{name: value})


def test_fractional_time_claims_truncate_toward_zero() -> None:
    assert claims(exp=EXPIRES + 0.9, nbf=-1.5).expires_at == EXPIRES
    assert claims(nbf=-1.5).not_before == -1


def test_null_not_before_means_none() -> None:
    assert claims(nbf=None).not_before is None


def test_a_non_string_issuer_is_malformed() -> None:
    with pytest.raises(MalformedError):
        claims(iss=7)


def test_null_issuer_is_not_an_error_but_never_matches() -> None:
    with pytest.raises(TokenIssuerError):
        check(claims(iss=None))


def test_valid_claims_pass_every_check() -> None:
    check(claims())


def test_other_issuer_is_refused() -> None:
    with pytest.raises(TokenIssuerError):
        check(claims(iss="https://other.test"))


def test_issuer_is_compared_exactly() -> None:
    with pytest.raises(TokenIssuerError):
        check(claims(iss=ISSUER + "/"))


def test_audience_must_be_among_those_listed() -> None:
    check(claims(aud=["https://x.test", AUDIENCE]))
    with pytest.raises(AudienceError):
        check(claims(aud=["https://x.test"]))


def test_issuer_is_checked_before_audience() -> None:
    with pytest.raises(TokenIssuerError):
        check(claims(iss="https://other.test", aud="https://x.test"))


def test_token_is_accepted_at_expiry_plus_leeway_and_refused_a_microsecond_later() -> None:
    last_accepted = NOW + timedelta(seconds=60) + LEEWAY
    check(claims(), now=last_accepted)
    with pytest.raises(ExpiredError):
        check(claims(), now=last_accepted + MICROSECOND)


def test_zero_leeway_refuses_a_microsecond_after_expiry() -> None:
    expiry = NOW + timedelta(seconds=60)
    check(claims(), now=expiry, leeway=timedelta(0))
    with pytest.raises(ExpiredError):
        check(claims(), now=expiry + MICROSECOND, leeway=timedelta(0))


def test_not_before_in_the_future_is_refused_beyond_leeway() -> None:
    future = claims(nbf=int(NOW.timestamp()) + 31)
    with pytest.raises(NotYetValidError):
        check(future)
    check(claims(nbf=int(NOW.timestamp()) + 30))


def test_issued_at_in_the_future_is_refused_beyond_leeway() -> None:
    check(claims(iat=int(NOW.timestamp()) + 30))
    with pytest.raises(NotYetValidError):
        check(claims(iat=int(NOW.timestamp()) + 31))


def test_expiry_is_checked_before_issued_at() -> None:
    with pytest.raises(ExpiredError):
        check(claims(exp=0, iat=EXPIRES * 2))


def test_refused_from_is_expiry_plus_leeway_plus_a_microsecond() -> None:
    assert (
        refused_from(EXPIRES, LEEWAY) == datetime.fromtimestamp(EXPIRES, UTC) + LEEWAY + MICROSECOND
    )


def test_refused_from_clamps_to_the_representable_range() -> None:
    assert refused_from(2**62 - 1, LEEWAY) == datetime.max.replace(tzinfo=UTC)
    assert refused_from(-(2**62) + 1, LEEWAY) == datetime.min.replace(tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"), [(5, 5), (5.9, 5), (-5.9, -5), (0, 0), (2**62 - 1, 2**62 - 1)]
)
def test_numeric_date_truncates_toward_zero(value: float, expected: int) -> None:
    assert numeric_date(value, "exp") == expected


@pytest.mark.parametrize(
    "value", [True, "5", None, [1], float("nan"), float("inf"), 2**62, -(2**62), 1e300]
)
def test_numeric_date_refuses_what_is_not_a_finite_number(value: object) -> None:
    with pytest.raises(MalformedError) as caught:
        numeric_date(value, "exp")
    assert caught.value.reason == "malformed"
