"""The asynchronous resource verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING

from isis_sdk._effects import run_async
from isis_sdk._resourcecore import ResourceCore, build_resource_core, resource_verify
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest, first_header

if TYPE_CHECKING:
    from isis_sdk._async_issuer import AsyncIssuer


class AsyncResource:
    """The asyncio counterpart of `isis_sdk.Resource`, created by `AsyncIssuer.resource`."""

    _issuer: AsyncIssuer
    _core: ResourceCore

    def __init__(self, issuer: AsyncIssuer, uri: str, audience: str | None) -> None:
        """Bind a resource verifier to ``issuer``.

        Raises ``ConfigurationError`` as `Issuer.resource` does.
        """
        self._issuer = issuer
        self._core = build_resource_core(issuer._context, uri, audience)

    @property
    def audience(self) -> str:
        """The audience access tokens must carry."""
        return self._core.audience

    async def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request`` from its ``Authorization`` header."""
        return await self.verify_authorization(first_header(request.headers, "authorization"))

    async def verify_authorization(self, authorization: str | None) -> Caller:
        """Return the caller of an ``Authorization`` header value; errors as `Resource`."""
        steps = resource_verify(self._core, authorization)
        return await run_async(steps, self._issuer._keys, self._issuer._replays)
