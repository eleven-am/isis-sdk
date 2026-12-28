"""The effect drivers: how verification steps are answered synchronously and asynchronously."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from _tokens import signer
from isis_sdk._effects import (
    AsyncVerification,
    Effect,
    HeldKeys,
    RefetchKeys,
    Remember,
    Steps,
    Verification,
    replay_unavailable,
    run,
    run_async,
)
from isis_sdk._jwks import parse_jwks
from isis_sdk._keys import KeySnapshot
from isis_sdk._verify import VerifierContext
from isis_sdk.errors import (
    ConfigurationError,
    KeysUnavailableError,
    MalformedError,
    ReplayUnavailableError,
    status_for,
)

EXPIRES = datetime(2026, 12, 28, 12, 1, tzinfo=UTC)
KEYS = parse_jwks(json.dumps({"keys": [signer("key-1").jwk()]}).encode())
FIRST = KeySnapshot(version=1, keys=KEYS)
SECOND = KeySnapshot(version=2, keys=KEYS)


CONTEXT = VerifierContext(
    issuer_url="https://isis.test",
    algorithms=("RS256",),
    leeway=timedelta(0),
    clock=lambda: EXPIRES,
)


def sync_world(keys: Any, replays: Any) -> Verification:
    return Verification(context=CONTEXT, keys=keys, replays=replays)


def async_world(keys: Any, replays: Any) -> AsyncVerification:
    return AsyncVerification(context=CONTEXT, keys=keys, replays=replays)


class Keys:
    def __init__(self, failure: KeysUnavailableError | None = None) -> None:
        self.refetched: list[int] = []
        self._failure = failure

    def held(self) -> KeySnapshot:
        if self._failure:
            raise self._failure
        return FIRST

    def refetch(self, observed_version: int) -> KeySnapshot:
        self.refetched.append(observed_version)
        return SECOND


class AsyncKeys(Keys):
    async def held(self) -> KeySnapshot:  # type: ignore[override]
        return super().held()

    async def refetch(self, observed_version: int) -> KeySnapshot:  # type: ignore[override]
        return super().refetch(observed_version)


class Replays:
    def __init__(self, answer: bool = True, failure: BaseException | None = None) -> None:
        self.remembered: list[tuple[str, datetime]] = []
        self._answer = answer
        self._failure = failure

    def remember(self, key: str, expires_at: datetime) -> bool:
        if self._failure:
            raise self._failure
        self.remembered.append((key, expires_at))
        return self._answer


class AsyncReplays(Replays):
    async def remember(self, key: str, expires_at: datetime) -> bool:  # type: ignore[override]
        return super().remember(key, expires_at)


def script(*effects: Effect, finish: str = "done") -> Steps[list[object]]:
    answers: list[object] = []
    for effect in effects:
        answers.append((yield effect))
    answers.append(finish)
    return answers


def test_effects_are_answered_in_order_and_the_result_is_returned() -> None:
    keys, replays = Keys(), Replays(answer=False)
    steps = script(HeldKeys(), RefetchKeys(1), Remember("k", EXPIRES))
    assert run(steps, sync_world(keys, replays)) == [FIRST, SECOND, False, "done"]
    assert (keys.refetched, replays.remembered) == ([1], [("k", EXPIRES)])


def test_steps_without_effects_return_their_result() -> None:
    assert run(script(), sync_world(Keys(), Replays())) == ["done"]


def test_error_raised_by_the_steps_propagates_and_closes_them() -> None:
    closed: list[bool] = []

    def failing() -> Steps[None]:
        try:
            yield HeldKeys()
            raise MalformedError(detail="bad")
        finally:
            closed.append(True)

    with pytest.raises(MalformedError):
        run(failing(), sync_world(Keys(), Replays()))
    assert closed == [True]


def test_error_from_the_key_source_propagates() -> None:
    keys = Keys(KeysUnavailableError(detail="down"))
    with pytest.raises(KeysUnavailableError, match="down"):
        run(script(HeldKeys()), sync_world(keys, Replays()))


def test_failing_replay_store_is_reported_as_unavailable() -> None:
    replays = Replays(failure=RuntimeError("the replay cache is full"))
    with pytest.raises(ReplayUnavailableError, match="the replay cache is full") as caught:
        run(script(Remember("k", EXPIRES)), sync_world(Keys(), replays))
    assert status_for(caught.value) == 503


def test_unknown_effect_is_a_programming_error() -> None:
    def unknown() -> Steps[None]:
        yield "nonsense"  # type: ignore[misc]

    with pytest.raises(TypeError):
        run(unknown(), sync_world(Keys(), Replays()))


def test_async_driver_answers_with_an_async_replay_store() -> None:
    keys, replays = AsyncKeys(), AsyncReplays(answer=False)
    steps = script(HeldKeys(), RefetchKeys(1), Remember("k", EXPIRES))
    assert asyncio.run(run_async(steps, async_world(keys, replays))) == [
        FIRST,
        SECOND,
        False,
        "done",
    ]
    assert replays.remembered == [("k", EXPIRES)]


def test_async_driver_calls_a_sync_replay_store_directly() -> None:
    replays = Replays()
    steps = script(Remember("k", EXPIRES))
    assert asyncio.run(run_async(steps, async_world(AsyncKeys(), replays))) == [True, "done"]


@pytest.mark.parametrize("store", [Replays, AsyncReplays])
def test_async_driver_reports_a_failing_replay_store(store: type[Replays]) -> None:
    replays = store(failure=ConnectionError("redis down"))
    with pytest.raises(ReplayUnavailableError, match="redis down"):
        asyncio.run(run_async(script(Remember("k", EXPIRES)), async_world(AsyncKeys(), replays)))


def test_async_driver_propagates_key_source_errors() -> None:
    keys = AsyncKeys(KeysUnavailableError(detail="down"))
    with pytest.raises(KeysUnavailableError):
        asyncio.run(run_async(script(HeldKeys()), async_world(keys, Replays())))


def test_cancellation_during_replay_is_not_turned_into_an_outage() -> None:
    replays = AsyncReplays(failure=asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run_async(script(Remember("k", EXPIRES)), async_world(AsyncKeys(), replays)))


def test_replay_failure_is_described_by_type_and_message() -> None:
    error = replay_unavailable(ValueError("boom"))
    assert (error.reason, error.detail) == ("replay_unavailable", "ValueError: boom")


class AwaitableReplays(Replays):
    def remember(self, key: str, expires_at: datetime) -> bool:
        async def answer() -> bool:
            return True

        return answer()  # type: ignore[return-value]


def test_a_synchronous_driver_refuses_a_replay_store_that_returns_an_awaitable() -> None:
    with pytest.raises(ConfigurationError, match="asynchronous"):
        run(script(Remember("k", EXPIRES)), sync_world(Keys(), AwaitableReplays()))
