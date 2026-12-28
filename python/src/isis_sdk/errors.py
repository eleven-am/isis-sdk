"""The error hierarchy: every failure the SDK raises, with a stable reason and an HTTP status."""

from __future__ import annotations

from typing import ClassVar

HTTP_UNAUTHORIZED = 401
HTTP_SERVICE_UNAVAILABLE = 503


class IsisError(Exception):
    """Base of every error the SDK raises.

    ``reason`` is a stable machine-readable code and ``status`` the HTTP status a server should
    answer with. The message is the reason, followed by the detail when there is one.
    """

    reason: str = "error"
    status: int = HTTP_UNAUTHORIZED

    def __init__(self, detail: str = "") -> None:
        message = f"isis: {self.reason}"
        super().__init__(f"{message}: {detail}" if detail else message)
        self.detail = detail


class NoCredentialError(IsisError):
    """The request carries no credential to verify."""

    reason = "no_credential"


class InvalidTokenError(IsisError):
    """A credential is present but is not acceptable.

    ``reason`` names the failure: the subclass default, or the value passed to the constructor
    ("replayed", "wrong_htm", "wrong_htu" and "unsupported_scheme" have no subclass).
    """

    default_reason: ClassVar[str] = "invalid_token"

    def __init__(self, reason: str | None = None, detail: str = "") -> None:
        self.reason = reason or self.default_reason
        super().__init__(detail)


class MalformedError(InvalidTokenError):
    """The token or one of its claims is structurally invalid."""

    default_reason = "malformed"


class DisallowedAlgorithmError(MalformedError):
    """The token's signing algorithm is not one the issuer uses."""

    default_reason = "disallowed_alg"


class WrongTypeError(InvalidTokenError):
    """The token's ``typ`` header is not the type this verifier accepts."""

    default_reason = "wrong_typ"


class ExpiredError(InvalidTokenError):
    """The token has expired, leeway included."""

    default_reason = "expired"


class NotYetValidError(InvalidTokenError):
    """The token's ``nbf`` or ``iat`` lies in the future, leeway included."""

    default_reason = "not_yet_valid"


class AudienceError(InvalidTokenError):
    """The token was issued for a different audience."""

    default_reason = "wrong_aud"


class SignatureError(InvalidTokenError):
    """The signature does not verify; the reason is "unknown_kid" or "bad_signature"."""

    default_reason = "bad_signature"


class SenderConstrainedError(InvalidTokenError):
    """The token is bound to a sender key (DPoP), which this SDK does not verify."""

    default_reason = "sender_constrained"


class IssuerMismatchError(IsisError):
    """The discovery document names a different issuer than the one requested."""

    reason = "wrong_iss"


class TokenIssuerError(InvalidTokenError, IssuerMismatchError):
    """The token's ``iss`` is not the issuer this verifier trusts."""

    default_reason = "wrong_iss"


class KeysUnavailableError(IsisError):
    """The issuer's signing keys cannot be loaded; verification fails closed."""

    reason = "keys_unavailable"
    status = HTTP_SERVICE_UNAVAILABLE


class ReplayUnavailableError(IsisError):
    """The replay store failed, so replay protection cannot be guaranteed."""

    reason = "replay_unavailable"
    status = HTTP_SERVICE_UNAVAILABLE


class DiscoveryError(IsisError):
    """The issuer's discovery document could not be fetched or parsed."""

    reason = "discovery"


class ConfigurationError(IsisError, ValueError):
    """An issuer, gate or resource was constructed with invalid settings."""

    reason = "configuration"


def status_for(error: BaseException) -> int:
    """Return the HTTP status to answer with for ``error``.

    503 for a keys or replay-store outage, 401 for everything else, including errors this SDK did
    not raise.
    """
    if isinstance(error, KeysUnavailableError | ReplayUnavailableError):
        return HTTP_SERVICE_UNAVAILABLE
    return HTTP_UNAUTHORIZED
