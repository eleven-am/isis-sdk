"""The synchronous issuer: discovery, key loading, and the gate and resource verifiers."""

from __future__ import annotations

import inspect
import threading
from datetime import UTC, datetime
from typing import cast

from isis_sdk import _keys
from isis_sdk._jws import ALGORITHM_RS256
from isis_sdk._keys import KeySnapshot, KeyState
from isis_sdk._verify import VerifierContext
from isis_sdk.errors import ConfigurationError
from isis_sdk.fetch import Fetcher, UrllibFetcher, try_fetch
from isis_sdk.gate import Gate
from isis_sdk.options import (
    IssuerMetadata,
    IssuerOptions,
    discovery_url,
    metadata_from_fetch,
    require_https,
    validate_metadata,
    validate_options,
)
from isis_sdk.replay import ReplayStore, process_replay_store
from isis_sdk.resource import Resource


def _system_clock() -> datetime:
    return datetime.now(UTC)


class _KeySource:
    """Loads and caches the issuer's keys; one lock is held across each download."""

    def __init__(self, uri: str, fetcher: Fetcher, options: IssuerOptions) -> None:
        self._uri = uri
        self._fetcher = fetcher
        self._lock = threading.Lock()
        self._state = KeyState(
            max_age=options.key_max_age,
            refetch_interval=options.key_refetch_interval,
            expiry=options.key_expiry,
        )

    def held(self) -> KeySnapshot:
        """Return the held key set, downloading it first when it is stale."""
        with self._lock:
            now = _keys.monotonic_seconds()
            if not self._state.is_fresh(now) and self._state.may_attempt(now):
                self._download()
            return self._state.held(_keys.monotonic_seconds())

    def refetch(self, observed_version: int) -> KeySnapshot:
        """Download the key set again unless a newer one is held or a download is too recent."""
        with self._lock:
            if self._state.may_refetch(observed_version, _keys.monotonic_seconds()):
                self._download()
            return self._state.refetched(observed_version)

    def _download(self) -> None:
        outcome = try_fetch(self._fetcher, self._uri)
        self._state.record_response(outcome, _keys.monotonic_seconds())


class Issuer:
    """A trusted isis issuer for synchronous code.

    Holds the issuer's signing keys behind a lock and creates the verifiers that use them. Safe to
    share between threads.
    """

    _context: VerifierContext
    _keys: _KeySource
    _replays: ReplayStore

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options, a non-https issuer without
        ``allow_insecure_requests``, or an `AsyncReplayStore`.
        """
        settings = options or IssuerOptions()
        validate_options(settings)
        validate_metadata(metadata, allow_insecure_requests=settings.allow_insecure_requests)
        clock = settings.clock or _system_clock
        store = settings.replay_store
        if store is not None and inspect.iscoroutinefunction(store.remember):
            raise ConfigurationError(detail="Issuer needs a synchronous replay store")
        self._metadata = metadata
        self._context = VerifierContext(
            issuer_url=metadata.issuer,
            algorithms=(ALGORITHM_RS256,),
            leeway=settings.leeway,
            clock=clock,
        )
        self._keys = _KeySource(metadata.jwks_uri, settings.fetcher or UrllibFetcher(), settings)
        self._replays = (
            cast(ReplayStore, store) if store is not None else process_replay_store(clock)
        )

    @classmethod
    def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> Issuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        settings = options or IssuerOptions()
        validate_options(settings)
        insecure = settings.allow_insecure_requests
        require_https(issuer_url, "the issuer URL", allow_insecure_requests=insecure)
        outcome = try_fetch(settings.fetcher or UrllibFetcher(), discovery_url(issuer_url))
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

    def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        self._keys.held()

    def gate(self, audience: str) -> Gate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        return Gate(self, audience)

    def resource(self, uri: str, *, audience: str | None = None) -> Resource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        return Resource(self, uri, audience)
