"""The asynchronous issuer: discovery, key loading, and the async gate and resource verifiers."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from isis_sdk import _keys
from isis_sdk._async_gate import AsyncGate
from isis_sdk._async_resource import AsyncResource
from isis_sdk._jws import ALGORITHM_RS256
from isis_sdk._keys import KeySnapshot, KeyState
from isis_sdk._verify import VerifierContext
from isis_sdk.fetch import Fetcher, UrllibFetcher, try_fetch
from isis_sdk.options import (
    IssuerMetadata,
    IssuerOptions,
    discovery_url,
    metadata_from_fetch,
    require_https,
    validate_metadata,
    validate_options,
)
from isis_sdk.replay import AsyncReplayStore, ReplayStore, process_replay_store


def _system_clock() -> datetime:
    return datetime.now(UTC)


class _AsyncKeySource:
    """Loads and caches the issuer's keys; one lock is held across each download."""

    def __init__(self, uri: str, fetcher: Fetcher, options: IssuerOptions) -> None:
        self._uri = uri
        self._fetcher = fetcher
        self._lock = asyncio.Lock()
        self._state = KeyState(
            max_age=options.key_max_age,
            refetch_interval=options.key_refetch_interval,
            expiry=options.key_expiry,
        )

    async def held(self) -> KeySnapshot:
        """Return the held key set, downloading it first when it is stale."""
        async with self._lock:
            now = _keys.monotonic_seconds()
            if not self._state.is_fresh(now) and self._state.may_attempt(now):
                await self._download()
            return self._state.held(_keys.monotonic_seconds())

    async def refetch(self, observed_version: int) -> KeySnapshot:
        """Download the key set again unless a newer one is held or a download is too recent."""
        async with self._lock:
            if self._state.may_refetch(observed_version, _keys.monotonic_seconds()):
                await self._download()
            return self._state.refetched(observed_version)

    async def _download(self) -> None:
        outcome = await asyncio.to_thread(try_fetch, self._fetcher, self._uri)
        self._state.record_response(outcome, _keys.monotonic_seconds())


class AsyncIssuer:
    """A trusted isis issuer for asyncio code.

    Mirrors `isis_sdk.Issuer`. Key downloads run the fetcher in a worker thread behind one
    ``asyncio.Lock``, so a burst of unknown key ids causes a single download. Bound to the event
    loop that first awaits it.
    """

    _context: VerifierContext
    _keys: _AsyncKeySource
    _replays: ReplayStore | AsyncReplayStore

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options or a non-https issuer without
        ``allow_insecure_requests``.
        """
        settings = options or IssuerOptions()
        validate_options(settings)
        validate_metadata(metadata, allow_insecure_requests=settings.allow_insecure_requests)
        clock = settings.clock or _system_clock
        self._metadata = metadata
        self._context = VerifierContext(
            issuer_url=metadata.issuer,
            algorithms=(ALGORITHM_RS256,),
            leeway=settings.leeway,
            clock=clock,
        )
        self._keys = _AsyncKeySource(
            metadata.jwks_uri, settings.fetcher or UrllibFetcher(), settings
        )
        self._replays = settings.replay_store or process_replay_store(clock)

    @classmethod
    async def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> AsyncIssuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        settings = options or IssuerOptions()
        validate_options(settings)
        insecure = settings.allow_insecure_requests
        require_https(issuer_url, "the issuer URL", allow_insecure_requests=insecure)
        fetcher = settings.fetcher or UrllibFetcher()
        outcome = await asyncio.to_thread(try_fetch, fetcher, discovery_url(issuer_url))
        metadata = metadata_from_fetch(outcome, issuer_url, allow_insecure_requests=insecure)
        return cls(metadata, settings)

    @property
    def url(self) -> str:
        """The issuer URL tokens must carry in ``iss``."""
        return self._metadata.issuer

    @property
    def metadata(self) -> IssuerMetadata:
        """The metadata the issuer was created with."""
        return self._metadata

    async def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        await self._keys.held()

    def gate(self, audience: str) -> AsyncGate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        return AsyncGate(self, audience)

    def resource(self, uri: str, *, audience: str | None = None) -> AsyncResource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        return AsyncResource(self, uri, audience)
