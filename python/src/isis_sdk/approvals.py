"""Durable asyncio approval guard for an application-owned effect."""

from __future__ import annotations

import base64
import hashlib
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace

from isis_sdk.approval_model import (
    ApprovalBinding,
    ApprovalEffect,
    ApprovalExecution,
    ApprovalIntent,
    ApprovalIssued,
    ApprovalOutcome,
    ApprovalRecord,
    ApprovalStage,
    ApprovalStatus,
    ApprovalStore,
    ApprovalTransport,
)

_ACTION = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_ARGUMENTS = 1 << 20


def _framed_digest(domain: bytes, parts: tuple[bytes, ...]) -> str:
    digest = hashlib.sha256(domain)
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return base64.urlsafe_b64encode(digest.digest()).decode("ascii").rstrip("=")


def action_approval_digest(action_type: str, version: str, arguments: bytes) -> str:
    """Digest canonical framing of the versioned action and exact application argument bytes."""
    if not _ACTION.fullmatch(action_type) or not _VERSION.fullmatch(version):
        raise ValueError("isis approvals: invalid action or version")
    if len(arguments) > _MAX_ARGUMENTS:
        raise ValueError("isis approvals: argument size exceeds bound")
    return _framed_digest(
        b"isis.approval.action.v1\0", (action_type.encode(), version.encode(), arguments)
    )


def approval_live(deadline: int | None, now: int) -> bool:
    """Return whether the supplied time is strictly before the deadline."""
    return deadline is not None and now < deadline


def approval_poll_disposition(code: str, interval: int) -> tuple[ApprovalStatus, int]:
    """Translate a CIBA status into a durable disposition and backoff."""
    if code == "authorization_pending":
        return "pending", interval
    if code == "slow_down":
        return "pending", min(300, interval + 5)
    if code == "access_denied":
        return "refused", interval
    if code == "expired_token":
        return "expired", interval
    return "unknown", interval


def _epoch_ms() -> int:
    return time.time_ns() // 1_000_000


@dataclass(frozen=True)
class ApprovalGuardOptions:
    """Registers the action's version and durable dependencies."""

    action_type: str
    version: str
    store: ApprovalStore
    issuer: ApprovalTransport
    now: Callable[[], int] = _epoch_ms


class ApprovalGuard:
    """Wrap an effect, admitting execution only on a winning durable start transition."""

    def __init__(self, options: ApprovalGuardOptions, effect: ApprovalEffect) -> None:
        action_approval_digest(options.action_type, options.version, b"")
        if not options.issuer.proof_key_id:
            raise ValueError("isis approvals: proof key is required")
        self._options = options
        self._effect = effect

    async def request(self, intent: ApprovalIntent, evidence: str) -> ApprovalOutcome:
        """Persist the frozen intent before starting or recovering its issuer approval."""
        draft = self._draft(intent, evidence)
        record = await self._options.store.create(draft)
        if not self._owns(record) or (
            record.operation_key,
            record.digest,
            record.proof_key_id,
            record.intent,
        ) != (draft.operation_key, draft.digest, draft.proof_key_id, draft.intent):
            raise ValueError("isis approvals: operation conflict")
        if record.stage != "draft":
            return self._view(record)
        sent_at = self._options.now()
        ack = await self._options.issuer.request(record, evidence)
        if not _UUID.fullmatch(ack.auth_request_id) or not (
            1 <= ack.expires_in <= 300 and 5 <= ack.interval <= 300
        ):
            raise ValueError("isis approvals: invalid acknowledgment")
        return await self._save(
            record,
            replace(
                record,
                stage="waiting",
                auth_request_id=ack.auth_request_id,
                approval_expiry_ms=sent_at + ack.expires_in * 1_000,
                poll_after_ms=self._options.now() + ack.interval * 1_000,
                poll_interval=ack.interval,
            ),
        )

    def _draft(self, intent: ApprovalIntent, evidence: str) -> ApprovalRecord:
        parts = intent.initiator.parts()
        if not evidence or not _UUID.fullmatch(intent.operation_id):
            raise ValueError("isis approvals: invalid operation or evidence")
        if not all(0 < len(part.encode()) <= 2048 for part in parts):
            raise ValueError("isis approvals: invalid initiator")
        for value in (intent.what, intent.why):
            value.encode()
            if not 0 < len(value) <= 1_000:
                raise ValueError("isis approvals: invalid display text")
        action_type, version = self._options.action_type, self._options.version
        digest = action_approval_digest(action_type, version, intent.arguments)
        key = _framed_digest(
            b"isis.approval.operation.v1\0",
            tuple(part.encode() for part in (*parts, action_type, intent.operation_id)),
        )
        return ApprovalRecord(
            str(uuid.uuid4()),
            key,
            action_type,
            version,
            digest,
            intent,
            self._options.issuer.proof_key_id,
        )

    async def outcome(self, request_id: str, initiator: ApprovalBinding) -> ApprovalOutcome:
        """Observe a result only for the original verified grant, without executing anything."""
        record = await self._read(request_id)
        if record.intent.initiator != initiator:
            raise ValueError("isis approvals: request unavailable")
        return self._view(record)

    async def step(self, request_id: str) -> ApprovalOutcome:
        """Advance one due transition. Step issued and ready rows immediately."""
        record = await self._read(request_id)
        if record.proof_key_id != self._options.issuer.proof_key_id:
            raise ValueError("isis approvals: proof key changed")
        match record.stage:
            case "waiting":
                return await self._poll(record)
            case "issued":
                return await self._consume(record)
            case "ready":
                return await self._start(record)
            case _:
                return self._view(record)

    async def recover_lost(self, request_id: str, revision: int) -> ApprovalOutcome:
        """Mark an orphaned poll or effect unknown only after fencing the stopped worker."""
        record = await self._read(request_id)
        if record.revision != revision or record.stage not in ("polling", "started"):
            raise ValueError("isis approvals: request unavailable")
        return await self._finish(record, "unknown")

    async def _poll(self, record: ApprovalRecord) -> ApprovalOutcome:
        now = self._options.now()
        if not approval_live(record.approval_expiry_ms, now):
            return await self._finish(record, "expired")
        if now < record.poll_after_ms:
            return self._view(record)
        claimed = await self._claim(record, "polling")
        if claimed is None:
            return self._view(await self._read(record.request_id))
        try:
            response = await self._options.issuer.poll(claimed)
        except Exception:
            return await self._finish(claimed, "unknown")
        if isinstance(response, ApprovalIssued):
            return (
                await self._save(
                    claimed, replace(claimed, stage="issued", consume_token=response.consume_token)
                )
                if response.consume_token
                else await self._finish(claimed, "unknown")
            )
        status, interval = approval_poll_disposition(response.code, claimed.poll_interval)
        if status != "pending":
            return await self._finish(claimed, status)
        return await self._save(
            claimed,
            replace(
                claimed,
                stage="waiting",
                poll_interval=interval,
                poll_after_ms=self._options.now() + interval * 1_000,
            ),
        )

    async def _consume(self, record: ApprovalRecord) -> ApprovalOutcome:
        if not approval_live(record.approval_expiry_ms, self._options.now()):
            return await self._finish(record, "expired")
        execution = await self._options.issuer.consume(record)
        if not _UUID.fullmatch(execution.id):
            raise ValueError("isis approvals: invalid execution")
        return await self._save(
            record,
            replace(
                record,
                stage="ready",
                consume_token=None,
                execution_id=execution.id,
                execution_expiry_ms=execution.expires_at_ms,
            ),
        )

    async def _start(self, record: ApprovalRecord) -> ApprovalOutcome:
        deadline, identifier = record.execution_expiry_ms, record.execution_id
        if not approval_live(deadline, self._options.now()):
            return await self._finish(record, "expired")
        digest = action_approval_digest(
            record.action_type, record.action_version, record.intent.arguments
        )
        if digest != record.digest or deadline is None or identifier is None:
            raise ValueError("isis approvals: invalid frozen action")
        claimed = await self._claim(record, "started")
        if claimed is None:
            return self._view(await self._read(record.request_id))
        if not approval_live(deadline, self._options.now()):
            return await self._finish(claimed, "expired")
        try:
            result = await self._effect(
                ApprovalExecution(identifier, deadline), record.intent.arguments
            )
        except Exception:
            return await self._finish(claimed, "unknown")
        return await self._finish(claimed, result.status, result.value)

    def _owns(self, record: ApprovalRecord) -> bool:
        return (record.action_type, record.action_version) == (
            self._options.action_type,
            self._options.version,
        )

    async def _read(self, request_id: str) -> ApprovalRecord:
        record = await self._options.store.read(request_id)
        if record is None or not self._owns(record):
            raise ValueError("isis approvals: request unavailable")
        return record

    async def _claim(self, record: ApprovalRecord, stage: ApprovalStage) -> ApprovalRecord | None:
        updated = replace(record, stage=stage, revision=record.revision + 1)
        return (
            updated
            if await self._options.store.compare_and_swap(record.revision, updated)
            else None
        )

    async def _save(self, record: ApprovalRecord, updated: ApprovalRecord) -> ApprovalOutcome:
        saved = await self._options.store.compare_and_swap(
            record.revision, replace(updated, revision=record.revision + 1)
        )
        return self._view(updated if saved else await self._read(record.request_id))

    async def _finish(
        self, record: ApprovalRecord, status: ApprovalStatus, value: bytes | None = None
    ) -> ApprovalOutcome:
        return await self._save(
            record,
            replace(record, stage="finished", status=status, result=value, consume_token=None),
        )

    def _view(self, record: ApprovalRecord) -> ApprovalOutcome:
        pending = record.stage in ("waiting", "polling", "issued")
        retry = max(0, (record.poll_after_ms - self._options.now() + 999) // 1_000)
        return ApprovalOutcome(
            request_id=record.request_id,
            status=record.status,
            stage=record.stage,
            expires_at_ms=record.approval_expiry_ms if pending else None,
            retry_after_seconds=retry if pending else None,
            value=record.result,
        )
