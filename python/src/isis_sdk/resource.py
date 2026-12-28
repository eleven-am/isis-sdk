"""The synchronous resource verifier."""

from __future__ import annotations

from isis_sdk._effects import Verification, run
from isis_sdk._resourcecore import (
    ResourceCore,
    build_resource_core,
    resource_verify,
    resource_verify_request,
)
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest


class Resource:
    """Verifies isis access tokens presented as ``Authorization: Bearer`` to one resource.

    Created by `Issuer.resource`.
    """

    _verification: Verification
    _core: ResourceCore

    def __init__(self, verification: Verification, uri: str, audience: str | None) -> None:
        """Bind a resource verifier to the issuer's ``verification``.

        Raises ``ConfigurationError`` as `Issuer.resource` does.
        """
        self._verification = verification
        self._core = build_resource_core(verification.context, uri, audience)

    @property
    def audience(self) -> str:
        """The audience access tokens must carry."""
        return self._core.audience

    def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request`` from its ``Authorization`` header.

        Errors are those of `verify_authorization`.
        """
        return run(resource_verify_request(self._core, request), self._verification)

    def verify_authorization(self, authorization: str | None) -> Caller:
        """Return the caller of an ``Authorization`` header value.

        Raises ``NoCredentialError`` without a bearer token, ``InvalidTokenError`` subclasses for a
        bad token (``SenderConstrainedError`` for a DPoP-bound one), and ``KeysUnavailableError``
        on a key outage.
        """
        return run(resource_verify(self._core, authorization), self._verification)
