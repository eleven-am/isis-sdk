"""The in-memory replay store: expiry, capacity, sweeping, threads and the process store."""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from isis_sdk import ConfigurationError, MemoryReplayStore
from isis_sdk.replay import process_replay_store

START = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)


class StepClock:
    """A clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now


def remember(store: MemoryReplayStore, key: str, expires_at: datetime, *, want: bool) -> None:
    got = store.remember(key, expires_at)
    assert got is want, f"remember({key!r}) = {got}, want {want}"


def test_a_key_is_refused_until_its_expiry() -> None:
    clock = StepClock()
    store = MemoryReplayStore(clock=clock)

    remember(store, "key", START + MINUTE, want=True)
    clock.now = START + timedelta(seconds=30)
    remember(store, "key", START + MINUTE, want=False)
    clock.now = START + 2 * MINUTE
    remember(store, "key", START + 3 * MINUTE, want=True)


def test_a_new_key_is_refused_with_an_error_when_the_store_is_full() -> None:
    clock = StepClock()
    store = MemoryReplayStore(2, clock=clock)
    remember(store, "short", START + MINUTE, want=True)
    remember(store, "long", START + 60 * MINUTE, want=True)

    with pytest.raises(RuntimeError, match="the replay cache is full"):
        store.remember("overflow", START + 60 * MINUTE)

    remember(store, "long", START + 60 * MINUTE, want=False)
    clock.now = START + 2 * MINUTE
    remember(store, "after", START + 60 * MINUTE, want=True)


def test_expired_entries_behind_a_live_head_are_swept_to_make_room() -> None:
    clock = StepClock()
    store = MemoryReplayStore(3, clock=clock)
    remember(store, "long", START + 60 * MINUTE, want=True)
    remember(store, "short", START + MINUTE, want=True)
    remember(store, "medium", START + 10 * MINUTE, want=True)
    with pytest.raises(RuntimeError, match="the replay cache is full"):
        store.remember("early", START + 60 * MINUTE)

    clock.now = START + 2 * MINUTE
    remember(store, "replacement", START + 150 * timedelta(seconds=1), want=True)

    remember(store, "long", START + 60 * MINUTE, want=False)
    clock.now = START + 3 * MINUTE
    remember(store, "next", START + 60 * MINUTE, want=True)


def test_concurrent_presentations_of_one_key_are_accepted_once() -> None:
    store = MemoryReplayStore(clock=lambda: START)
    results: list[bool] = []
    start = threading.Barrier(16)

    def present() -> None:
        start.wait()
        results.append(store.remember("shared", START + MINUTE))

    threads = [threading.Thread(target=present) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results.count(True) == 1, f"accepted {results.count(True)} times, want once"
    assert len(results) == 16


def test_the_default_clock_is_the_system_clock() -> None:
    store = MemoryReplayStore()
    expires_at = datetime.now(UTC) + MINUTE

    remember(store, "key", expires_at, want=True)
    remember(store, "key", expires_at, want=False)
    remember(store, "expired", datetime.now(UTC) - MINUTE, want=True)
    remember(store, "expired", datetime.now(UTC) + MINUTE, want=True)


def test_process_stores_share_one_cache_and_read_their_own_clock() -> None:
    key = f"process-{uuid.uuid4()}"
    first_clock = StepClock()
    second_clock = StepClock()
    first = process_replay_store(first_clock)
    second = process_replay_store(second_clock)

    assert first.remember(key, START + MINUTE) is True
    assert second.remember(key, START + MINUTE) is False, "the second view must see the first"

    second_clock.now = START + 2 * MINUTE
    assert second.remember(key, START + 3 * MINUTE) is True, "the second clock decides expiry"


@pytest.mark.parametrize("capacity", [0, -1])
def test_a_store_without_room_for_a_key_is_a_configuration_error(capacity: int) -> None:
    with pytest.raises(ConfigurationError, match="capacity"):
        MemoryReplayStore(capacity)
