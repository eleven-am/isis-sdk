"""The error hierarchy: reasons, statuses and the isinstance relations callers rely on."""

from __future__ import annotations

import pytest

from isis_sdk import (
    AudienceError,
    ConfigurationError,
    DisallowedAlgorithmError,
    DiscoveryError,
    ExpiredError,
    InvalidTokenError,
    IsisError,
    IssuerMismatchError,
    KeysUnavailableError,
    MalformedError,
    NoCredentialError,
    NotYetValidError,
    ReplayUnavailableError,
    SenderConstrainedError,
    SignatureError,
    TokenIssuerError,
    WrongTypeError,
    status_for,
)

TOKEN_ERRORS = [
    (InvalidTokenError, "invalid_token"),
    (MalformedError, "malformed"),
    (DisallowedAlgorithmError, "disallowed_alg"),
    (WrongTypeError, "wrong_typ"),
    (ExpiredError, "expired"),
    (NotYetValidError, "not_yet_valid"),
    (AudienceError, "wrong_aud"),
    (SignatureError, "bad_signature"),
    (SenderConstrainedError, "sender_constrained"),
    (TokenIssuerError, "wrong_iss"),
]


@pytest.mark.parametrize(("error_type", "reason"), TOKEN_ERRORS)
def test_token_error_default_reason_and_status(
    error_type: type[InvalidTokenError], reason: str
) -> None:
    error = error_type()
    assert (error.reason, error.status) == (reason, 401), f"{error_type.__name__}: got {error!r}"
    assert isinstance(error, IsisError)


@pytest.mark.parametrize("reason", ["replayed", "wrong_htm", "wrong_htu", "unsupported_scheme"])
def test_invalid_token_error_carries_a_given_reason(reason: str) -> None:
    error = InvalidTokenError("detail text", reason=reason)
    assert error.reason == reason
    assert str(error) == f"isis: {reason}: detail text"


def test_signature_error_reason_can_be_unknown_kid() -> None:
    assert SignatureError("no key matches", reason="unknown_kid").reason == "unknown_kid"


def test_a_fixed_reason_error_takes_the_detail_positionally() -> None:
    error = MalformedError("sub is required")
    assert (error.reason, error.detail) == ("malformed", "sub is required")
    assert str(error) == "isis: malformed: sub is required"


@pytest.mark.parametrize(
    "error_type",
    [type_ for type_, _ in TOKEN_ERRORS]
    + [IsisError, KeysUnavailableError, DiscoveryError, ConfigurationError],
)
def test_every_error_takes_a_detail_and_a_keyword_reason(error_type: type[IsisError]) -> None:
    plain = error_type("why")
    assert plain.detail == "why"
    assert error_type("why", reason="custom").reason == "custom"
    assert error_type(reason="custom").detail == ""


def test_status_follows_the_class_status_alone() -> None:
    class Busy(IsisError):
        status = 503

    assert status_for(Busy()) == 503


def test_message_without_detail_is_the_reason() -> None:
    assert str(NoCredentialError()) == "isis: no_credential"


def test_disallowed_algorithm_is_malformed() -> None:
    assert isinstance(DisallowedAlgorithmError(), MalformedError)


def test_token_issuer_error_is_both_token_and_issuer_mismatch() -> None:
    error = TokenIssuerError()
    assert isinstance(error, InvalidTokenError)
    assert isinstance(error, IssuerMismatchError)


def test_issuer_mismatch_error_is_not_an_invalid_token() -> None:
    error = IssuerMismatchError("other issuer")
    assert not isinstance(error, InvalidTokenError)
    assert error.reason == "wrong_iss"


def test_configuration_error_is_a_value_error() -> None:
    assert isinstance(ConfigurationError("bad option"), ValueError)


@pytest.mark.parametrize(
    ("error", "want"),
    [
        (KeysUnavailableError(), 503),
        (ReplayUnavailableError(), 503),
        (NoCredentialError(), 401),
        (MalformedError(), 401),
        (TokenIssuerError(), 401),
        (DiscoveryError(), 401),
        (ConfigurationError(), 500),
        (RuntimeError("not ours"), 401),
    ],
)
def test_status_for(error: BaseException, want: int) -> None:
    assert status_for(error) == want, f"status_for({error!r})"


def test_outage_errors_carry_their_status() -> None:
    assert KeysUnavailableError().status == 503
    assert ReplayUnavailableError().status == 503
