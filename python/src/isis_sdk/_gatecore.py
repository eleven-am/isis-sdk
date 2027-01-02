"""Gate verification as a generator of effects, shared by `Gate` and `AsyncGate`."""

from __future__ import annotations

from dataclasses import dataclass
from weakref import WeakValueDictionary

from isis_sdk._decode import DecodedClaims, caller_from, decode_claims
from isis_sdk._effects import Remember, Steps
from isis_sdk._registered import refused_from
from isis_sdk._target import (
    canonical_address_of,
    canonical_origin,
    check_url_parses,
    has_userinfo,
    normalized_target,
    request_path,
)
from isis_sdk._verify import TYPE_ASSERTION, VerifierContext, verify_token
from isis_sdk.caller import Caller, gate_confirmation
from isis_sdk.errors import ConfigurationError, InvalidTokenError, MalformedError, NoCredentialError
from isis_sdk.request import Headers, IncomingRequest, first_header, header_pairs

ASSERTION_HEADER = "x-isis-assertion"
REPLAY_KEY_PREFIX = "assertion"

IDENTITY_HEADERS = frozenset(
    {
        "x-isis-subject-type",
        "x-isis-user-id",
        "x-isis-user-email",
        "x-isis-user-name",
        "x-isis-user-given-name",
        "x-isis-user-family-name",
        "x-isis-groups",
        "x-isis-service-id",
        "x-isis-service-name",
        "x-isis-service-slug",
        "x-isis-service-owner-id",
        "x-isis-credential",
        "x-isis-client-id",
        "x-isis-scopes",
        "x-isis-credential-expires",
        ASSERTION_HEADER,
    }
)


@dataclass(frozen=True)
class GateCore:
    """The settings a gate verification needs: the verifier context and the app's addresses.

    ``audience`` is the canonical address assertions are issued for and ``origin`` its scheme and
    host, against which the bound URL is checked.
    """

    ctx: VerifierContext
    audience: str
    origin: str


def build_gate_core(ctx: VerifierContext, audience: str) -> GateCore:
    """Build the core for the app at ``audience``.

    Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, carries user
    information, or is a URL that Go's ``url.Parse`` refuses.
    """
    if not audience:
        raise ConfigurationError("a gate needs the audience its assertions carry")
    origin = canonical_origin(audience)
    if not origin:
        raise ConfigurationError(f"the gate audience {audience!r} needs a scheme and a host")
    if has_userinfo(audience):
        raise ConfigurationError("the gate audience must not carry user information")
    try:
        check_url_parses(audience)
    except ValueError as exc:
        raise ConfigurationError(f"the gate audience {audience!r} is not a valid URL") from exc
    return GateCore(ctx=ctx, audience=canonical_address_of(audience), origin=origin)


def gate_verify(core: GateCore, request: IncomingRequest) -> Steps[Caller]:
    """Verify the assertion of ``request`` and return its caller; rules G2 to C7.

    Raises ``NoCredentialError`` without an assertion, any token error, ``MalformedError`` for
    invalid claims, ``InvalidTokenError`` for a wrong method, wrong URL or replay, and
    ``ReplayUnavailableError`` when the replay store fails.
    """
    assertion = first_header(request.headers, ASSERTION_HEADER)
    if not assertion:
        raise NoCredentialError
    return (yield from _verify_assertion(core, request, assertion))


def gate_verify_optional(core: GateCore, request: IncomingRequest) -> Steps[Caller | None]:
    """Verify like `gate_verify`, but return None for a request that is anonymous.

    A request without an assertion is anonymous. It raises ``MalformedError`` when it carries a
    header of `IDENTITY_HEADERS` (underscores read as hyphens) with a non-empty value.
    """
    assertion = first_header(request.headers, ASSERTION_HEADER)
    if assertion:
        return (yield from _verify_assertion(core, request, assertion))
    name = _identity_header_name(request.headers)
    if name is not None:
        raise MalformedError(f"{name} without an assertion")
    return None


def _verify_assertion(core: GateCore, request: IncomingRequest, assertion: str) -> Steps[Caller]:
    verified = yield from verify_token(core.ctx, assertion, core.audience, TYPE_ASSERTION)
    decoded = decode_claims(verified.payload)
    expires_at = verified.claims.expires_at
    _check_binding(core, decoded, request)
    yield from _remember_assertion(core, decoded, expires_at)
    caller = gate_confirmation(caller_from(decoded, expires_at, None))
    _isis_callers[id(caller)] = caller
    return caller


_isis_callers: WeakValueDictionary[int, Caller] = WeakValueDictionary()


def is_verified_approval_caller(caller: Caller) -> bool:
    """Check that the Isis gate authenticated this exact caller object."""
    return _isis_callers.get(id(caller)) is caller


def _check_binding(core: GateCore, decoded: DecodedClaims, request: IncomingRequest) -> None:
    if not decoded.htm or decoded.htu is None:
        raise MalformedError("the assertion needs htm and htu")
    if decoded.htm != request.method:
        raise InvalidTokenError("the assertion is for another method", reason="wrong_htm")
    claimed = normalized_target(decoded.htu)
    if not claimed or claimed != normalized_target(core.origin + request_path(request.target)):
        raise InvalidTokenError("the assertion is for another URL", reason="wrong_htu")


def _remember_assertion(core: GateCore, decoded: DecodedClaims, expires_at: int) -> Steps[None]:
    if not decoded.jti:
        raise MalformedError("the assertion needs a nonempty jti")
    key = f"{REPLAY_KEY_PREFIX}\n{core.ctx.issuer_url}\n{decoded.jti}"
    fresh = yield Remember(key, refused_from(expires_at, core.ctx.leeway))
    if fresh is not True:
        raise InvalidTokenError("the assertion has been used before", reason="replayed")


def _identity_header_name(headers: Headers) -> str | None:
    for name, value in header_pairs(headers):
        normalised = name.lower().replace("_", "-")
        if normalised in IDENTITY_HEADERS and value:
            return normalised
    return None
