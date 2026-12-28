"""Resource verification as a generator of effects, shared by `Resource` and `AsyncResource`."""

from __future__ import annotations

from dataclasses import dataclass

from isis_sdk._effects import Steps
from isis_sdk._verify import VerifierContext
from isis_sdk.caller import Caller


@dataclass(frozen=True)
class ResourceCore:
    """The settings a resource verification needs: the verifier context and the audience."""

    ctx: VerifierContext
    audience: str


def build_resource_core(ctx: VerifierContext, uri: str, audience: str | None) -> ResourceCore:
    """Build the core for the resource at ``uri``.

    The audience is ``audience`` when given, otherwise the canonical address of ``uri``. Raises
    ``ConfigurationError`` when ``uri`` has no scheme or host.
    """
    raise NotImplementedError


def read_credential(authorization: str | None) -> str:
    """Return the bearer token of an ``Authorization`` header value (rule S1).

    Raises ``NoCredentialError`` for an absent, empty or unrecognised scheme, and
    ``InvalidTokenError`` with reason "unsupported_scheme" for a DPoP token.
    """
    raise NotImplementedError


def resource_verify(core: ResourceCore, authorization: str | None) -> Steps[Caller]:
    """Verify the access token in ``authorization`` and return its caller (rules S1 to S6).

    Raises the errors of `read_credential`, any token error, ``MalformedError`` for invalid claims
    or ID-token members, and ``SenderConstrainedError`` for a DPoP-bound token.
    """
    raise NotImplementedError
