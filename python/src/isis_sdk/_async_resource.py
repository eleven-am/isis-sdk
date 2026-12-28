"""The asynchronous resource verifier."""

from __future__ import annotations

from isis_sdk._effects import AsyncVerification, run_async
from isis_sdk._resourcecore import (
    ResourceCore,
    build_resource_core,
    resource_verify,
    resource_verify_request,
)
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest


class AsyncResource:
    """The asyncio counterpart of `isis_sdk.Resource`, created by `AsyncIssuer.resource`."""

    _verification: AsyncVerification
    _core: ResourceCore

    def __init__(self, verification: AsyncVerification, uri: str, audience: str | None) -> None:
        """Bind a resource verifier to the issuer's ``verification``.

        Raises ``ConfigurationError`` as `Issuer.resource` does.
        """
        self._verification = verification
        self._core = build_resource_core(verification.context, uri, audience)

    @property
    def audience(self) -> str:
        """The audience access tokens must carry."""
        return self._core.audience

    async def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request`` from its ``Authorization`` header."""
        return await run_async(resource_verify_request(self._core, request), self._verification)

    async def verify_authorization(self, authorization: str | None) -> Caller:
        """Return the caller of an ``Authorization`` header value; errors as `Resource`."""
        return await run_async(resource_verify(self._core, authorization), self._verification)
