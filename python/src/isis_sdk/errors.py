"""The error hierarchy: every failure the SDK raises, with a stable reason and an HTTP status."""

from __future__ import annotations

HTTP_UNAUTHORIZED = 401
HTTP_INTERNAL_SERVER_ERROR = 500
HTTP_SERVICE_UNAVAILABLE = 503


class IsisError(Exception):
    """Base of every error the SDK raises.

    ``reason`` is a stable machine-readable code and ``status`` the HTTP status a server should
    answer with; ``status`` belongs to the class alone. ``detail`` is free text for logs. The
    reason defaults to the class's own; a generic class takes another one by keyword. The message
    is the reason, followed by the detail when there is one.
    """

    reason: str = "error"
    status: int = HTTP_UNAUTHORIZED

    def __init__(self, detail: str = "", *, reason: str | None = None) -> None:
        if reason is not None:
            self.reason = reason
        message = f"isis: {self.reason}"
        super().__init__(f"{message}: {detail}" if detail else message)
        self.detail = detail


class NoCredentialError(IsisError):
    """The request carries no credential to verify."""

    reason = "no_credential"


class InvalidTokenError(IsisError):
    """A credential is present but is not acceptable.

    The reason is the subclass's, or the one passed by keyword ("replayed", "wrong_htm",
    "wrong_htu" and "unsupported_scheme" have no subclass).
    """

    reason = "invalid_token"


class MalformedError(InvalidTokenError):
    """The token or one of its claims is structurally invalid."""

    reason = "malformed"


class DisallowedAlgorithmError(MalformedError):
    """The token's signing algorithm is not one the issuer uses."""

    reason = "disallowed_alg"


class WrongTypeError(InvalidTokenError):
    """The token's ``typ`` header is not the type this verifier accepts."""

    reason = "wrong_typ"


class ExpiredError(InvalidTokenError):
    """The token has expired, leeway included."""

    reason = "expired"


class NotYetValidError(InvalidTokenError):
    """The token's ``nbf`` or ``iat`` lies in the future, leeway included."""

    reason = "not_yet_valid"


class AudienceError(InvalidTokenError):
    """The token was issued for a different audience."""

    reason = "wrong_aud"


class SignatureError(InvalidTokenError):
    """The signature does not verify; the reason is "bad_signature" or "unknown_kid"."""

    reason = "bad_signature"


class SenderConstrainedError(InvalidTokenError):
    """The token is bound to a sender key (DPoP), which this SDK does not verify."""

    reason = "sender_constrained"


class IssuerMismatchError(IsisError):
    """The discovery document names a different issuer than the one requested."""

    reason = "wrong_iss"


class TokenIssuerError(InvalidTokenError, IssuerMismatchError):
    """The token's ``iss`` is not the issuer this verifier trusts."""

    reason = "wrong_iss"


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
    """An issuer, gate or resource was constructed with invalid settings, or one is unusable.

    Its status is 500: a server misconfiguration is not a refusal of the caller's credential.
    """

    reason = "configuration"
    status = HTTP_INTERNAL_SERVER_ERROR


def status_for(error: BaseException) -> int:
    """Return the HTTP status to answer with for ``error``.

    The ``status`` of an `IsisError` (503 for a keys or replay-store outage, 500 for a configuration
    error), 401 for everything else, including errors this SDK did not raise.
    """
    return error.status if isinstance(error, IsisError) else HTTP_UNAUTHORIZED
