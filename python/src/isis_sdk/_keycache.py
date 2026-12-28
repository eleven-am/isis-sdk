"""Key caches for the two issuers: the state machine plus the lock that makes downloads safe.

Readers of fresh keys never wait for a download. A stale reader, or a reader that wants a newer
key set, joins the one download in progress or starts it; the start is recorded before the
download begins, so the refetch interval limits downloads however the callers end.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable

from isis_sdk import _keys
from isis_sdk._jwks import load_keys
from isis_sdk._keys import KeySnapshot, KeyState
from isis_sdk.fetch import Fetcher

NeedsLoad = Callable[[float], bool]
Answer = Callable[[float], KeySnapshot]


class KeyCache:
    """The key cache of `Issuer`; safe to share between threads.

    One lock guards the state and is never held across a download; a second lock lets one
    download run at a time while the other callers wait for it.
    """

    def __init__(self, uri: str, fetcher: Fetcher, state: KeyState) -> None:
        self._uri = uri
        self._fetcher = fetcher
        self._state = state
        self._state_lock = threading.Lock()
        self._download_lock = threading.Lock()

    def held(self) -> KeySnapshot:
        """Return the held key set, downloading it first when it is stale."""
        return self._serve(lambda now: not self._state.is_fresh(now), self._state.held)

    def refetch(self, observed_version: int) -> KeySnapshot:
        """Download the key set again unless a newer one is held or a download is too recent."""
        return self._serve(
            lambda _: self._state.is_current(observed_version),
            lambda _: self._state.refetched(observed_version),
        )

    def _serve(self, needs_load: NeedsLoad, answer: Answer) -> KeySnapshot:
        with self._state_lock:
            now = _keys.monotonic_seconds()
            if not needs_load(now):
                return answer(now)
        with self._download_lock:
            with self._state_lock:
                now = _keys.monotonic_seconds()
                if not needs_load(now) or not self._state.may_attempt(now):
                    return answer(now)
                self._state.begin_attempt(now)
            loaded = load_keys(self._fetcher, self._uri)
            with self._state_lock:
                now = _keys.monotonic_seconds()
                self._state.record_load(loaded, now)
                return answer(now)


class AsyncKeyCache:
    """The key cache of `AsyncIssuer`; bound to the event loop that first awaits it.

    The download runs in a worker thread as its own task. Waiters await it through a shield, so
    cancelling a waiter neither cancels the download nor loses its result.
    """

    def __init__(self, uri: str, fetcher: Fetcher, state: KeyState) -> None:
        self._uri = uri
        self._fetcher = fetcher
        self._state = state
        self._inflight: asyncio.Task[None] | None = None

    async def held(self) -> KeySnapshot:
        """Return the held key set, downloading it first when it is stale."""
        return await self._serve(lambda now: not self._state.is_fresh(now), self._state.held)

    async def refetch(self, observed_version: int) -> KeySnapshot:
        """Download the key set again unless a newer one is held or a download is too recent."""
        return await self._serve(
            lambda _: self._state.is_current(observed_version),
            lambda _: self._state.refetched(observed_version),
        )

    async def _serve(self, needs_load: NeedsLoad, answer: Answer) -> KeySnapshot:
        now = _keys.monotonic_seconds()
        if not needs_load(now):
            return answer(now)
        download = self._inflight
        if download is None:
            if not self._state.may_attempt(now):
                return answer(now)
            self._state.begin_attempt(now)
            download = asyncio.ensure_future(self._download())
            self._inflight = download
        await asyncio.shield(download)
        return answer(_keys.monotonic_seconds())

    async def _download(self) -> None:
        try:
            loaded = await asyncio.to_thread(load_keys, self._fetcher, self._uri)
            self._state.record_load(loaded, _keys.monotonic_seconds())
        finally:
            self._inflight = None
