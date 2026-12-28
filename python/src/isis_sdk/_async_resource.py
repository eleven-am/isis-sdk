"""The asynchronous resource verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING

from isis_sdk._resourcecore import ResourceCore
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest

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
        raise NotImplementedError

    @property
    def audience(self) -> str:
        """The audience access tokens must carry."""
        raise NotImplementedError

    async def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request`` from its ``Authorization`` header."""
        raise NotImplementedError

    async def verify_authorization(self, authorization: str | None) -> Caller:
        """Return the caller of an ``Authorization`` header value; errors as `Resource`."""
        raise NotImplementedError
