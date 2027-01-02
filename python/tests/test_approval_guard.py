"""Shared approval framing and durable guard behavior."""

import asyncio
import json
from pathlib import Path

import pytest

from isis_sdk import (
    ApprovalAcknowledgment,
    ApprovalBinding,
    ApprovalEffectResult,
    ApprovalExecution,
    ApprovalGuard,
    ApprovalGuardOptions,
    ApprovalIntent,
    ApprovalIssued,
    ApprovalRecord,
    action_approval_digest,
)
from isis_sdk.approvals import approval_live, approval_poll_disposition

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
        assert approval_poll_disposition(vector["response"], vector["interval"]) == (
            vector["status"],
            vector["next_interval"],
        )


class _Store:
    def __init__(self) -> None:
        self.rows: dict[str, ApprovalRecord] = {}

    async def create(self, draft: ApprovalRecord) -> ApprovalRecord:
        for record in self.rows.values():
            if record.operation_key == draft.operation_key:
                return record
        self.rows[draft.request_id] = draft
        return draft

    async def read(self, request_id: str) -> ApprovalRecord | None:
        return self.rows.get(request_id)

    async def compare_and_swap(self, revision: int, replacement: ApprovalRecord) -> bool:
        if self.rows[replacement.request_id].revision != revision:
            return False
        self.rows[replacement.request_id] = replacement
        return True


class _Transport:
    proof_key_id = "test-key"

    async def request(self, draft: ApprovalRecord, evidence: str) -> ApprovalAcknowledgment:
        return ApprovalAcknowledgment("a0d3a443-515c-4c64-bc97-40adb02c1044", 300, 5)

    async def poll(self, request: ApprovalRecord) -> ApprovalIssued:
        return ApprovalIssued("synthetic-token")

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
        assert (await guard.step(pending.request_id)).stage == "issued"
        assert (await guard.step(pending.request_id)).stage == "ready"
        restarted = ApprovalGuard(options, effect)
        await asyncio.gather(guard.step(pending.request_id), restarted.step(pending.request_id))
        assert effects == [b"shopping"]
        assert (await guard.outcome(pending.request_id, binding)).status == "completed"

    asyncio.run(run())
