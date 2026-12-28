"""Gate verification as a generator of effects, shared by `Gate` and `AsyncGate`."""

from __future__ import annotations

from dataclasses import dataclass

from isis_sdk._effects import Steps
from isis_sdk._verify import VerifierContext
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest

ASSERTION_HEADER = "x-isis-assertion"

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

    Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries user
    information.
    """
    raise NotImplementedError


def gate_verify(core: GateCore, request: IncomingRequest) -> Steps[Caller]:
    """Verify the assertion of ``request`` and return its caller; rules G2 to C7.

    Raises ``NoCredentialError`` without an assertion, any token error, ``MalformedError`` for
    invalid claims, ``InvalidTokenError`` for a wrong method, wrong URL or replay, and
    ``ReplayUnavailableError`` when the replay store fails.
    """
    raise NotImplementedError


def gate_verify_optional(core: GateCore, request: IncomingRequest) -> Steps[Caller | None]:
    """Verify like `gate_verify`, but return None for a request that is anonymous.

    A request without an assertion is anonymous. It raises ``MalformedError`` when it carries a
    header of `IDENTITY_HEADERS` (underscores read as hyphens) with a non-empty value.
    """
    raise NotImplementedError
