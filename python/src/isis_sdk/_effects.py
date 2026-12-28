"""Effects a verification asks of its driver, and the drivers that perform them.

Verification is written once as a generator that yields effects; `run` performs them
synchronously and `run_async` asynchronously.
"""

from __future__ import annotations

import inspect
from collections.abc import Generator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol, TypeAlias, TypeVar

from isis_sdk._keys import KeySnapshot
from isis_sdk.errors import ReplayUnavailableError
from isis_sdk.replay import AsyncReplayStore, ReplayStore

T = TypeVar("T")


@dataclass(frozen=True)
class HeldKeys:
    """Ask for the held key snapshot, loading keys when none is fresh."""


@dataclass(frozen=True)
class RefetchKeys:
    """Ask for a reload of the keys after a failure on ``observed_version``."""

    observed_version: int


@dataclass(frozen=True)
class Remember:
    """Ask the replay store to record ``key`` until ``expires_at``; the answer is a bool."""

    key: str
    expires_at: datetime


Effect: TypeAlias = HeldKeys | RefetchKeys | Remember
Steps: TypeAlias = Generator[Effect, Any, T]


class KeySource(Protocol):
    """Supplies key snapshots to the synchronous driver."""

    def held(self) -> KeySnapshot:
        """Return the held snapshot, loading it when it is not fresh."""
        ...

    def refetch(self, observed_version: int) -> KeySnapshot:
        """Reload the keys unless a newer version is held or reloading is rate-limited."""
        ...


class AsyncKeySource(Protocol):
    """Supplies key snapshots to the asynchronous driver."""

    async def held(self) -> KeySnapshot:
        """Return the held snapshot, loading it when it is not fresh."""
        ...

    async def refetch(self, observed_version: int) -> KeySnapshot:
        """Reload the keys unless a newer version is held or reloading is rate-limited."""
        ...


def run(steps: Steps[T], keys: KeySource, replays: ReplayStore) -> T:
    """Drive ``steps`` to completion, answering each effect from ``keys`` and ``replays``.

    Returns the generator's result. Verification errors propagate; a failing replay store is
    raised as ``ReplayUnavailableError``.
    """
    try:
        effect = next(steps)
        while True:
            effect = steps.send(_answer(effect, keys, replays))
    except StopIteration as finished:
        result: T = finished.value
        return result
    finally:
        steps.close()


def _answer(effect: Effect, keys: KeySource, replays: ReplayStore) -> Any:
    match effect:
        case HeldKeys():
            return keys.held()
        case RefetchKeys(observed_version):
            return keys.refetch(observed_version)
        case Remember(key, expires_at):
            try:
                return replays.remember(key, expires_at)
            except Exception as exc:
                raise replay_unavailable(exc) from exc
    raise TypeError(f"unknown effect {effect!r}")


async def run_async(
    steps: Steps[T], keys: AsyncKeySource, replays: ReplayStore | AsyncReplayStore
) -> T:
    """Drive ``steps`` to completion, awaiting the key source and an asynchronous replay store.

    A synchronous replay store is called directly. Errors behave as in `run`.
    """
    try:
        effect = next(steps)
        while True:
            effect = steps.send(await _answer_async(effect, keys, replays))
    except StopIteration as finished:
        result: T = finished.value
        return result
    finally:
        steps.close()


async def _answer_async(
    effect: Effect, keys: AsyncKeySource, replays: ReplayStore | AsyncReplayStore
) -> Any:
    match effect:
        case HeldKeys():
            return await keys.held()
        case RefetchKeys(observed_version):
            return await keys.refetch(observed_version)
        case Remember(key, expires_at):
            try:
                outcome = replays.remember(key, expires_at)
                return await outcome if inspect.isawaitable(outcome) else outcome
            except Exception as exc:
                raise replay_unavailable(exc) from exc
    raise TypeError(f"unknown effect {effect!r}")


def replay_unavailable(exc: BaseException) -> ReplayUnavailableError:
    """Return the ``ReplayUnavailableError`` that reports the replay-store failure ``exc``."""
    return ReplayUnavailableError(detail=f"{type(exc).__name__}: {exc}")
