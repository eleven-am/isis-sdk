"""The asynchronous issuer: discovery, key loading, and the async gate and resource verifiers."""

from __future__ import annotations

import asyncio

from isis_sdk._async_gate import AsyncGate
from isis_sdk._async_resource import AsyncResource
from isis_sdk._effects import AsyncKeySource
from isis_sdk._verify import VerifierContext
from isis_sdk.options import IssuerMetadata, IssuerOptions
from isis_sdk.replay import AsyncReplayStore, ReplayStore


class AsyncIssuer:
    """A trusted isis issuer for asyncio code.

    Mirrors `isis_sdk.Issuer`. Key downloads run the fetcher in a worker thread behind one
    ``asyncio.Lock``, so a burst of unknown key ids causes a single download. Bound to the event
    loop that first awaits it.
    """

    _context: VerifierContext
    _keys: AsyncKeySource
    _replays: ReplayStore | AsyncReplayStore
    _lock: asyncio.Lock

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options or a non-https issuer without
        ``allow_insecure_requests``.
        """
        raise NotImplementedError

    @classmethod
    async def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> AsyncIssuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        raise NotImplementedError

    @property
    def url(self) -> str:
        """The issuer URL tokens must carry in ``iss``."""
        raise NotImplementedError

    @property
    def metadata(self) -> IssuerMetadata:
        """The metadata the issuer was created with."""
        raise NotImplementedError

    async def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        raise NotImplementedError

    def gate(self, audience: str) -> AsyncGate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        raise NotImplementedError

    def resource(self, uri: str, *, audience: str | None = None) -> AsyncResource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        raise NotImplementedError
