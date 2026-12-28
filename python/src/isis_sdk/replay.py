"""Replay protection: the store contracts and the in-memory store."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import datetime
from typing import Protocol

from isis_sdk.errors import ConfigurationError
from isis_sdk.options import system_clock

MAX_ENTRIES = 65_536


class ReplayStore(Protocol):
    """Remembers assertion ids until they can no longer be accepted."""

    def remember(self, key: str, expires_at: datetime) -> bool:
        """Atomically check and record ``key`` until ``expires_at``.

        Returns False when ``key`` is already held. Raises on a store failure.
        """
        ...


class AsyncReplayStore(Protocol):
    """The asynchronous form of `ReplayStore`, for stores such as Redis clients."""

    async def remember(self, key: str, expires_at: datetime) -> bool:
        """Atomically check and record ``key`` until ``expires_at``.

        Returns False when ``key`` is already held. Raises on a store failure.
        """
        ...


class _ProofCache:
    """The expiry-ordered table behind every in-memory store, guarded by one lock."""

    def __init__(self, capacity: int) -> None:
        if capacity < 1:
            raise ConfigurationError(f"the replay store capacity must be positive, got {capacity}")
        self._capacity = capacity
        self._expiries: dict[str, datetime] = {}
        self._earliest_expiry: datetime | None = None
        self._lock = threading.Lock()

    def remember(self, key: str, expires_at: datetime, now: datetime) -> bool:
        with self._lock:
            self._drop_expired_head(now)
            known = self._expiries.get(key)
            if known is not None and known > now:
                return False
            self._expiries.pop(key, None)
            if len(self._expiries) >= self._capacity:
                self._sweep(now)
            if len(self._expiries) >= self._capacity:
                raise RuntimeError("the replay cache is full")
            self._expiries[key] = expires_at
            if self._earliest_expiry is not None and expires_at < self._earliest_expiry:
                self._earliest_expiry = expires_at
            return True

    def _drop_expired_head(self, now: datetime) -> None:
        while self._expiries:
            oldest = next(iter(self._expiries))
            if self._expiries[oldest] > now:
                return
            del self._expiries[oldest]

    def _sweep(self, now: datetime) -> None:
        if self._earliest_expiry is not None and now < self._earliest_expiry:
            return
        self._earliest_expiry = None
        for key, expires_at in list(self._expiries.items()):
            if expires_at <= now:
                del self._expiries[key]
            elif self._earliest_expiry is None or expires_at < self._earliest_expiry:
                self._earliest_expiry = expires_at


class _ClockedStore:
    """A `ReplayStore` that records into a shared `_ProofCache`, reading time from its clock."""

    def __init__(self, cache: _ProofCache, clock: Callable[[], datetime]) -> None:
        self._cache = cache
        self._clock = clock

    def remember(self, key: str, expires_at: datetime) -> bool:
        """Record ``key`` and return True, or return False when a live entry holds it.

        Raises ``RuntimeError("the replay cache is full")`` when no expired entry can be dropped
        to make room.
        """
        return self._cache.remember(key, expires_at, self._clock())


class MemoryReplayStore(_ClockedStore):
    """A thread-safe `ReplayStore` holding at most ``capacity`` live keys in memory.

    ``clock`` returns aware UTC time and defaults to the system clock. Raises
    ``ConfigurationError`` when ``capacity`` is less than one.
    """

    def __init__(
        self, capacity: int = MAX_ENTRIES, *, clock: Callable[[], datetime] | None = None
    ) -> None:
        super().__init__(_ProofCache(capacity), clock or system_clock)


_PROCESS_CACHE = _ProofCache(MAX_ENTRIES)


def process_replay_store(clock: Callable[[], datetime]) -> ReplayStore:
    """Return a view of the one process-wide store that reads time from ``clock``.

    Every issuer without its own store shares the underlying cache.
    """
    return _ClockedStore(_PROCESS_CACHE, clock)
