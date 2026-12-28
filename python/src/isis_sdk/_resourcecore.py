"""Resource verification as a generator of effects, shared by `Resource` and `AsyncResource`."""

from __future__ import annotations

from dataclasses import dataclass

from isis_sdk._decode import caller_from, decode_claims
from isis_sdk._effects import Steps
from isis_sdk._spaces import trim_space
from isis_sdk._target import canonical_origin, check_url_parses, escaped_path, request_path
from isis_sdk._verify import TYPE_ACCESS_TOKEN, VerifierContext, verify_token
from isis_sdk.caller import Caller, Credential
from isis_sdk.errors import (
    ConfigurationError,
    InvalidTokenError,
    MalformedError,
    NoCredentialError,
    SenderConstrainedError,
)
from isis_sdk.request import IncomingRequest, first_header

AUTHORIZATION_HEADER = "authorization"
SCHEME_BEARER = "bearer"
SCHEME_DPOP = "dpop"
REASON_UNSUPPORTED_SCHEME = "unsupported_scheme"


@dataclass(frozen=True)
class ResourceCore:
    """The settings a resource verification needs: the verifier context and the audience."""

    ctx: VerifierContext
    audience: str


def build_resource_core(ctx: VerifierContext, uri: str, audience: str | None) -> ResourceCore:
    """Build the core for the resource at ``uri``.

    The audience is ``audience`` when given, otherwise the lower-cased scheme and host of ``uri``
    without its default port, followed by its escaped path exactly as written, a trailing slash
    included. Raises ``ConfigurationError`` when ``uri`` has no scheme or host, or is a URI that
    Go's ``url.Parse`` refuses (see `check_url_parses`).
    """
    origin = canonical_origin(uri)
    if origin == "":
        raise ConfigurationError("the resource URI must be an absolute URL")
    try:
        path = escaped_path(request_path(uri))
        check_url_parses(uri)
    except ValueError as exc:
        raise ConfigurationError(f"the resource URI is invalid: {exc}") from exc
    return ResourceCore(ctx=ctx, audience=audience or origin + path)


def read_credential(authorization: str | None) -> str:
    """Return the bearer token of an ``Authorization`` header value (rule S1).

    Raises ``NoCredentialError`` for an absent, empty or unrecognised scheme, and
    ``InvalidTokenError`` with reason "unsupported_scheme" for a DPoP token.
    """
    scheme, _, rest = trim_space(authorization or "").partition(" ")
    token = trim_space(rest)
    if token == "":
        raise NoCredentialError
    folded = scheme.lower() if scheme.isascii() else ""
    if folded == SCHEME_BEARER:
        return token
    if folded == SCHEME_DPOP:
        raise InvalidTokenError(
            "DPoP-bound tokens are not supported", reason=REASON_UNSUPPORTED_SCHEME
        )
    raise NoCredentialError


def resource_verify_request(core: ResourceCore, request: IncomingRequest) -> Steps[Caller]:
    """Verify the ``Authorization`` header of ``request``; errors are those of `resource_verify`."""
    return resource_verify(core, first_header(request.headers, AUTHORIZATION_HEADER))


def resource_verify(core: ResourceCore, authorization: str | None) -> Steps[Caller]:
    """Verify the access token in ``authorization`` and return its caller (rules S1 to S6).

    Raises the errors of `read_credential`, any token error, ``MalformedError`` for invalid claims
    or ID-token members, and ``SenderConstrainedError`` for a DPoP-bound token.
    """
    token = read_credential(authorization)
    verified = yield from verify_token(core.ctx, token, core.audience, TYPE_ACCESS_TOKEN)
    decoded = decode_claims(verified.payload)
    if decoded.carries_id_token_claims:
        raise MalformedError("an identity token cannot be used as an access token")
    if decoded.thumbprint:
        raise SenderConstrainedError("the token is bound to a DPoP key")
    return caller_from(decoded, verified.claims.expires_at, Credential.OAUTH)
