"""Gate replay protection: the replayed refusal, store failures, the key format and async stores."""

from __future__ import annotations

from datetime import datetime

import pytest

from _flavors import AsyncFlavor, Flavor
from _gateworld import AUDIENCE, make_world, request_with, user_caller
from _vectors import payload_of
from isis_sdk import InvalidTokenError, ReplayUnavailableError, status_for


def test_an_assertion_presented_twice_is_replayed(flavor: Flavor) -> None:
    world = make_world(flavor)
    request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))
    flavor.verify(world.gate, request)

    with pytest.raises(InvalidTokenError) as raised:
        flavor.verify(world.gate, request)

    assert raised.value.reason == "replayed"
    assert status_for(raised.value) == 401


class FailingStore:
    def remember(self, key: str, expires_at: datetime) -> bool:
        raise RuntimeError("the replay cache is full")


def test_a_failing_replay_store_makes_the_gate_unavailable(flavor: Flavor) -> None:
    world = make_world(flavor, replay_store=FailingStore())
    request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))

    with pytest.raises(ReplayUnavailableError) as raised:
        flavor.verify(world.gate, request)

    assert status_for(raised.value) == 503


class RecordingStore:
    """Accepts every key and remembers what it was asked to record."""

    def __init__(self) -> None:
        self.keys: list[str] = []

    def remember(self, key: str, expires_at: datetime) -> bool:
        self.keys.append(key)
        return True


def test_the_replay_key_is_the_format_shared_with_the_other_sdks(flavor: Flavor) -> None:
    store = RecordingStore()
    world = make_world(flavor, replay_store=store)
    token = world.fake.assertion_for(AUDIENCE, user_caller())
    jti = payload_of(token)["jti"]

    flavor.verify(world.gate, request_with(token))

    assert store.keys == [f"assertion\n{world.fake.url}\n{jti}"]


class AsyncMemoryStore:
    """An asynchronous store, as a Redis client would be."""

    def __init__(self, *, failing: bool = False) -> None:
        self._seen: set[str] = set()
        self._failing = failing

    async def remember(self, key: str, expires_at: datetime) -> bool:
        if self._failing:
            raise OSError("the store is down")
        fresh = key not in self._seen
        self._seen.add(key)
        return fresh


def test_an_async_gate_uses_an_asynchronous_replay_store() -> None:
    flavor = AsyncFlavor()
    try:
        world = make_world(flavor, replay_store=AsyncMemoryStore())
        request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))
        flavor.verify(world.gate, request)

        with pytest.raises(InvalidTokenError) as replayed:
            flavor.verify(world.gate, request)
    finally:
        flavor.close()

    assert replayed.value.reason == "replayed"


def test_an_async_gate_with_a_failing_store_is_unavailable() -> None:
    flavor = AsyncFlavor()
    try:
        world = make_world(flavor, replay_store=AsyncMemoryStore(failing=True))
        request = request_with(world.fake.assertion_for(AUDIENCE, user_caller()))

        with pytest.raises(ReplayUnavailableError) as raised:
            flavor.verify(world.gate, request)
    finally:
        flavor.close()

    assert status_for(raised.value) == 503
