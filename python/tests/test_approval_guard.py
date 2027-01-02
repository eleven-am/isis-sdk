"""Shared approval framing and durable guard behavior."""

import asyncio
import json
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Literal, cast

import pytest

from isis_sdk import (
    ApprovalAcknowledgment,
    ApprovalBinding,
    ApprovalEffectResult,
    ApprovalExecution,
    ApprovalGuard,
    ApprovalGuardOptions,
    ApprovalIntent,
    ApprovalInvalidState,
    ApprovalIssued,
    ApprovalIssuerError,
    ApprovalOwnerRequired,
    ApprovalPollStatus,
    ApprovalRecord,
    ApprovalUnavailable,
    action_approval_digest,
)
from isis_sdk.approvals import approval_live, approval_poll_disposition
from isis_sdk.testing import run_approval_store_tests

_VECTORS = json.loads(
    (Path(__file__).parents[2] / "spec/vectors/v1/approval_guard.json").read_text(encoding="utf-8")
)


def test_action_approval_shared_vectors() -> None:
    for vector in _VECTORS["digests"]:
        assert (
            action_approval_digest(
                vector["action"], vector["version"], vector["arguments"].encode()
            )
            == vector["digest"]
        )
    for vector in _VECTORS["deadlines"]:
        assert approval_live(vector["deadline_ms"], vector["now_ms"]) is vector["live"]
    for vector in _VECTORS["poll"]:
        disposition = approval_poll_disposition(vector["response"], vector["interval"])
        assert disposition.status == vector["status"]
        assert disposition.interval_seconds == vector["next_interval"]


class _Store:
    def __init__(self) -> None:
        self.rows: dict[str, ApprovalRecord] = {}
        self.after_start: Callable[[], None] | None = None

    async def create(self, draft: ApprovalRecord) -> ApprovalRecord:
        for record in self.rows.values():
            if record.operation_key == draft.operation_key:
                return deepcopy(record)
        self.rows[draft.request_id] = deepcopy(draft)
        return deepcopy(draft)

    async def read(self, request_id: str) -> ApprovalRecord | None:
        return deepcopy(self.rows.get(request_id))

    async def compare_and_swap(self, revision: int, replacement: ApprovalRecord) -> bool:
        if self.rows[replacement.request_id].revision != revision:
            return False
        self.rows[replacement.request_id] = deepcopy(replacement)
        if replacement.stage == "started" and self.after_start is not None:
            self.after_start()
        return True


def test_store_conformance() -> None:
    asyncio.run(run_approval_store_tests(_Store))


class _Transport:
    proof_key_id = "test-key"

    async def request(self, draft: ApprovalRecord, evidence: str) -> ApprovalAcknowledgment:
        return ApprovalAcknowledgment("a0d3a443-515c-4c64-bc97-40adb02c1044", 300, 5)

    async def poll(self, request: ApprovalRecord) -> ApprovalPollStatus | ApprovalIssued:
        return ApprovalIssued("synthetic-token", "passkey")

    async def consume(self, request: ApprovalRecord) -> ApprovalExecution:
        return ApprovalExecution("e0d3a443-515c-4c64-bc97-40adb02c1044", 302_000)


def test_guard_persists_consumed_intent_and_only_one_worker_starts() -> None:
    async def run() -> None:
        now = 2_000
        effects: list[bytes] = []
        binding = ApprovalBinding(
            "https://issuer.example.test", "client", "owner", "agent", "grant"
        )
        options = ApprovalGuardOptions("profile.open", "1", _Store(), _Transport(), lambda: now)

        async def effect(execution: ApprovalExecution, args: bytes) -> ApprovalEffectResult:
            assert execution.expires_at_ms == 302_000
            effects.append(args)
            return ApprovalEffectResult("completed")

        guard = ApprovalGuard(options, effect)
        intent = ApprovalIntent(
            binding, "b0d3a443-515c-4c64-bc97-40adb02c1044", b"shopping", "Open", "Read"
        )
        pending = await guard.request(intent, "test-evidence")
        assert (await guard.request(intent, "test-retry")).request_id == pending.request_id
        stranger = ApprovalBinding(
            "https://issuer.example.test", "client", "owner", "agent", "other"
        )
        with pytest.raises(ValueError, match="unavailable"):
            await guard.outcome(pending.request_id, stranger)
        assert not effects
        now += 5_000
        await guard.step(pending.request_id)
        await guard.step(pending.request_id)
        assert isinstance(options.store, _Store)
        assert options.store.rows[pending.request_id].stage == "ready"
        restarted = ApprovalGuard(options, effect)
        await asyncio.gather(guard.step(pending.request_id), restarted.step(pending.request_id))
        assert effects == [b"shopping"]
        assert (await guard.outcome(pending.request_id, binding)).status == "completed"

    asyncio.run(run())


_BINDING = ApprovalBinding("https://issuer.example.test", "client", "owner", "agent", "grant")
_OPERATION = "b0d3a443-515c-4c64-bc97-40adb02c1044"
_INTENT = ApprovalIntent(_BINDING, _OPERATION, b"shopping", "Open", "Read")


class _ScenarioTransport(_Transport):
    def __init__(self) -> None:
        self.poll_reply: ApprovalPollStatus | Exception | None = None
        self.consume_error: Exception | None = None
        self.operations: list[str] = []

    async def poll(self, request: ApprovalRecord) -> ApprovalPollStatus | ApprovalIssued:
        if isinstance(self.poll_reply, Exception):
            raise self.poll_reply
        return self.poll_reply or await super().poll(request)

    async def consume(self, request: ApprovalRecord) -> ApprovalExecution:
        self.operations.append(request.intent.operation_id)
        if self.consume_error:
            raise self.consume_error
        return await super().consume(request)


class _Scenario:
    def __init__(self) -> None:
        self.clock = 2000
        self.store = _Store()
        self.issuer = _ScenarioTransport()
        self.effects: list[bytes] = []
        self.invalid_effect = False
        self.guard = ApprovalGuard(
            ApprovalGuardOptions("profile.open", "1", self.store, self.issuer, lambda: self.clock),
            self.effect,
        )

    async def effect(self, execution: ApprovalExecution, args: bytes) -> ApprovalEffectResult:
        self.effects.append(args)
        invalid = cast(Literal["completed"], "pending")
        return ApprovalEffectResult(invalid if self.invalid_effect else "completed")

    async def begin(self) -> str:
        pending = await self.guard.request(_INTENT, "fixture")
        self.clock += 5000
        return pending.request_id


@pytest.mark.parametrize("vector", _VECTORS["consume"])
def test_consume_disposition(vector: dict[str, object]) -> None:
    async def run() -> None:
        scenario = _Scenario()
        scenario.issuer.consume_error = ApprovalIssuerError(
            str(vector["response"]), cast(int, vector["http_status"])
        )
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        if vector["status"] == "pending":
            with pytest.raises(ApprovalIssuerError):
                await scenario.guard.step(identifier)
        else:
            await scenario.guard.step(identifier)
        assert (await scenario.guard.outcome(identifier, _BINDING)).status == vector["status"]
        assert scenario.effects == []

    asyncio.run(run())


@pytest.mark.parametrize(
    ("code", "retry", "delay", "interval"),
    [("slow_down", 0, 10, 10)]
    + [
        (
            row["response"],
            row["retry_after_seconds"],
            row["next_delay_seconds"],
            row["next_interval"],
        )
        for row in _VECTORS["poll"]
        if "retry_after_seconds" in row
    ],
)
def test_poll_backoff(code: str, retry: int, delay: int, interval: int) -> None:
    async def run() -> None:
        scenario = _Scenario()
        scenario.issuer.poll_reply = ApprovalPollStatus(code, retry)
        identifier = await scenario.begin()
        assert (await scenario.guard.step(identifier)).retry_after_seconds == delay
        record = scenario.store.rows[identifier]
        assert record.poll_interval == interval
        assert record.poll_after_ms == scenario.clock + delay * 1000

    asyncio.run(run())


@pytest.mark.parametrize(
    ("code", "status"),
    [("access_denied", "refused"), ("expired_token", "expired"), ("invalid_grant", "unknown")],
)
def test_poll_final_outcome(code: str, status: str) -> None:
    async def run() -> None:
        scenario = _Scenario()
        scenario.issuer.poll_reply = ApprovalPollStatus(code)
        assert (await scenario.guard.step(await scenario.begin())).status == status

    asyncio.run(run())


@pytest.mark.parametrize("clock", [302000, 302001])
def test_effect_cannot_start_after_deadline(clock: int) -> None:
    async def run() -> None:
        scenario = _Scenario()
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        ready = await scenario.guard.step(identifier)
        assert ready.expires_at_ms == 302000
        assert ready.retry_after_seconds == 5
        scenario.clock = clock
        assert (await scenario.guard.step(identifier)).status == "expired"
        assert not scenario.effects

    asyncio.run(run())


def test_start_claim_rechecks_the_deadline() -> None:
    async def run() -> None:
        scenario = _Scenario()
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        ready = await scenario.guard.step(identifier)
        assert ready.expires_at_ms is not None
        deadline = ready.expires_at_ms

        def expire() -> None:
            scenario.clock = deadline

        scenario.store.after_start = expire
        assert (await scenario.guard.step(identifier)).status == "expired"
        assert not scenario.effects

    asyncio.run(run())


def test_running_effect_can_complete_after_expiry() -> None:
    async def run() -> None:
        scenario = _Scenario()
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        ready = await scenario.guard.step(identifier)
        phases = _VECTORS["pending_outcomes"]
        assert ready.phase == phases["ready"]["phase"]
        assert (ready.expires_at_ms is not None) is phases["ready"]["has_expires_at"]

        async def effect(execution: ApprovalExecution, args: bytes) -> ApprovalEffectResult:
            await asyncio.sleep(0)
            scenario.clock = execution.expires_at_ms + 1
            running = await scenario.guard.outcome(identifier, _BINDING)
            assert running.phase == phases["started"]["phase"]
            assert (running.expires_at_ms is not None) is phases["started"]["has_expires_at"]
            assert running.retry_after_seconds == 5
            return ApprovalEffectResult("completed")

        worker = ApprovalGuard(
            ApprovalGuardOptions(
                "profile.open", "1", scenario.store, scenario.issuer, lambda: scenario.clock
            ),
            effect,
        )
        assert (await worker.step(identifier)).status == "completed"
        assert (await worker.outcome(identifier, _BINDING)).status == "completed"

    asyncio.run(run())


def test_worker_cancellation_reaches_running_effect() -> None:
    async def run() -> None:
        scenario = _Scenario()
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        await scenario.guard.step(identifier)
        entered, stopped = asyncio.Event(), asyncio.Event()

        async def effect(execution: ApprovalExecution, args: bytes) -> ApprovalEffectResult:
            entered.set()
            try:
                await asyncio.Future[None]()
            finally:
                stopped.set()
            return ApprovalEffectResult("completed")

        worker = ApprovalGuard(
            ApprovalGuardOptions(
                "profile.open", "1", scenario.store, scenario.issuer, lambda: scenario.clock
            ),
            effect,
        )
        task = asyncio.create_task(worker.step(identifier))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()

    asyncio.run(run())


def test_lost_poll_and_recovery() -> None:
    async def run() -> None:
        scenario = _Scenario()
        scenario.issuer.poll_reply = OSError("synthetic response loss")
        identifier = await scenario.begin()
        with pytest.raises(OSError, match="response loss"):
            await scenario.guard.step(identifier)
        assert (await scenario.guard.outcome(identifier, _BINDING)).status == "unknown"
        scenario = _Scenario()
        identifier = await scenario.begin()
        row = scenario.store.rows[identifier]
        scenario.store.rows[identifier] = replace(row, stage="polling", revision=row.revision + 1)
        with pytest.raises(ApprovalUnavailable):
            await scenario.guard.recover_lost(identifier, row.revision)
        assert (await scenario.guard.recover_lost(identifier, row.revision + 1)).status == "unknown"

    asyncio.run(run())


def test_consume_retry_uses_the_same_original_operation() -> None:
    async def run() -> None:
        scenario = _Scenario()
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        scenario.issuer.consume_error = OSError("synthetic response loss")
        with pytest.raises(OSError, match="response loss"):
            await scenario.guard.step(identifier)
        scenario.issuer.consume_error = None
        await scenario.guard.step(identifier)
        assert scenario.issuer.operations == [_OPERATION, _OPERATION]
        assert (
            scenario.store.rows[identifier].execution_id == "e0d3a443-515c-4c64-bc97-40adb02c1044"
        )
        assert scenario.store.rows[identifier].execution_expiry_ms == 302_000

    asyncio.run(run())


def test_missing_id_and_missing_evidence_are_typed() -> None:
    async def run() -> None:
        scenario = _Scenario()
        with pytest.raises(ApprovalUnavailable):
            await scenario.guard.outcome("missing", _BINDING)
        with pytest.raises(ApprovalOwnerRequired):
            await scenario.guard.request(_INTENT, "")

    asyncio.run(run())


def test_invalid_effect_result_ends_unknown() -> None:
    async def run() -> None:
        scenario = _Scenario()
        scenario.invalid_effect = True
        identifier = await scenario.begin()
        await scenario.guard.step(identifier)
        await scenario.guard.step(identifier)
        with pytest.raises(ApprovalInvalidState, match="invalid effect result"):
            await scenario.guard.step(identifier)
        assert (await scenario.guard.outcome(identifier, _BINDING)).status == "unknown"

    asyncio.run(run())
