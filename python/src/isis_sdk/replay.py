"""Replay protection: the store contracts and the in-memory store."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Protocol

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


class MemoryReplayStore:
    """A thread-safe `ReplayStore` holding at most ``capacity`` live keys in memory.

    ``clock`` returns aware UTC time and defaults to the system clock.
    """

    def __init__(
        self, capacity: int = MAX_ENTRIES, *, clock: Callable[[], datetime] | None = None
    ) -> None:
        self._capacity = capacity
        self._clock = clock

    def remember(self, key: str, expires_at: datetime) -> bool:
        """Record ``key`` and return True, or return False when a live entry holds it.

        Raises ``RuntimeError("the replay cache is full")`` when no expired entry can be dropped
        to make room.
        """
        raise NotImplementedError


def process_replay_store(clock: Callable[[], datetime]) -> ReplayStore:
    """Return a view of the one process-wide store that reads time from ``clock``.

    Every issuer without its own store shares the underlying cache.
    """
    raise NotImplementedError
