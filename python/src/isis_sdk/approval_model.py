"""App-owned durable records and boundaries for action approval."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import ClassVar, Literal, Protocol

from isis_sdk.approval_protocol import POLL_SECONDS, ApprovalInvalidState, canonical_uuid

ApprovalMethod = Literal["passkey", "totp", "email_code"]

ApprovalTerminalStatus = Literal[
    "refused", "expired", "completed", "failed_before_side_effect", "unknown"
]
ApprovalStatus = Literal["pending", ApprovalTerminalStatus]
ApprovalPhase = Literal["awaiting_start", "executing"]
ApprovalStage = Literal["draft", "waiting", "polling", "issued", "ready", "started", "finished"]


@dataclass(frozen=True)
class ApprovalBinding:
    """The original grant as verified on this resource's admitted request."""

    issuer: str
    resource_client_id: str
    owner_id: str
    assistant_id: str
    grant_id: str

    def parts(self) -> tuple[str, ...]:
        """Get the ordered identities used for operation deduplication."""
        return (
            self.issuer,
            self.resource_client_id,
            self.owner_id,
            self.assistant_id,
            self.grant_id,
        )


@dataclass(frozen=True)
class ApprovalIntent:
    """Exact caller-bound application arguments and verbatim approval text."""

    initiator: ApprovalBinding
    operation_id: str
    arguments: bytes
    what: str
    why: str
    preview: str | None = None


@dataclass(frozen=True)
class ApprovalRecord:
    """A protected durable record. Times ending in ms use epoch milliseconds."""

    request_id: str
    operation_key: str
    action_type: str
    action_version: str
    digest: str
    intent: ApprovalIntent = field(repr=False)
    proof_key_id: str
    revision: int = 0
    stage: ApprovalStage = "draft"
    terminal_status: ApprovalTerminalStatus | None = None
    auth_request_id: str | None = field(default=None, repr=False)
    consume_token: str | None = field(default=None, repr=False)
    execution_id: str | None = None
    approval_expiry_ms: int | None = None
    poll_after_ms: int = 0
    poll_interval: int = POLL_SECONDS
    execution_expiry_ms: int | None = None
    result: bytes | None = field(default=None, repr=False)

    def validate(self) -> None:
        """Reject invalid combinations of lifecycle state and payload."""
        execution = (
            canonical_uuid(self.execution_id)
            and self.execution_expiry_ms is not None
            and self.execution_expiry_ms > 0
        )
        empty_execution = self.execution_id is None and self.execution_expiry_ms is None
        match self.stage:
            case "draft":
                valid = (
                    self.terminal_status is None
                    and empty_execution
                    and self.approval_expiry_ms is not None
                )
            case "waiting" | "polling":
                valid = (
                    self.terminal_status is None
                    and empty_execution
                    and self.approval_expiry_ms is not None
                    and canonical_uuid(self.auth_request_id)
                )
            case "issued":
                valid = (
                    self.terminal_status is None
                    and empty_execution
                    and self.approval_expiry_ms is not None
                    and bool(self.consume_token)
                )
            case "ready" | "started":
                valid = self.terminal_status is None and execution
            case "finished":
                valid = (
                    self.terminal_status
                    in ("refused", "expired", "completed", "failed_before_side_effect", "unknown")
                    and empty_execution
                )
            case _:
                valid = False
        if not valid:
            raise ApprovalInvalidState("isis approvals: invalid record")


@dataclass(frozen=True)
class ApprovalAcknowledgment:
    """Initial CIBA handle and integer scheduling bounds in seconds."""

    auth_request_id: str
    expires_in: int
    interval: int


@dataclass(frozen=True)
class ApprovalPollStatus:
    """The issuer's CIBA disposition code."""

    code: str
    retry_after_seconds: int = 0


@dataclass(frozen=True, repr=False)
class ApprovalIssued:
    """A consume token whose CIBA identity, client and action binding were verified."""

    consume_token: str
    method: ApprovalMethod


@dataclass(frozen=True)
class ApprovalExecution:
    """Issuer execution fence and exclusive deadline in epoch milliseconds."""

    id: str
    expires_at_ms: int


@dataclass(frozen=True)
class ApprovalEffectResult:
    """Execution result with the app's definitive disposition."""

    status: Literal["completed", "failed_before_side_effect"]
    value: bytes | None = None


@dataclass(frozen=True)
class ApprovalAwaitingStart:
    """The operation has an exclusive start deadline and has not been claimed."""

    request_id: str
    expires_at_ms: int
    retry_after_seconds: int
    status: Literal["pending"] = field(default="pending", init=False)
    phase: Literal["awaiting_start"] = field(default="awaiting_start", init=False)
    value: ClassVar[None] = None


@dataclass(frozen=True)
class ApprovalExecuting:
    """The worker has claimed the effect. The outcome carries no expiry."""

    request_id: str
    retry_after_seconds: int
    status: Literal["pending"] = field(default="pending", init=False)
    phase: Literal["executing"] = field(default="executing", init=False)
    expires_at_ms: ClassVar[None] = None
    value: ClassVar[None] = None


@dataclass(frozen=True)
class ApprovalFinished:
    """A terminal outcome and its optional app-safe result."""

    request_id: str
    status: ApprovalTerminalStatus
    value: bytes | None = None
    phase: ClassVar[None] = None
    expires_at_ms: ClassVar[None] = None
    retry_after_seconds: ClassVar[None] = None


ApprovalOutcome = ApprovalAwaitingStart | ApprovalExecuting | ApprovalFinished
"""Agent-visible status and result with no OAuth artifacts."""


class ApprovalStore(Protocol):
    """The app must insert by operation key and conditionally write durable revisions."""

    async def create(self, draft: ApprovalRecord) -> ApprovalRecord:
        """Return the committed draft or its existing same-operation record."""

    async def read(self, request_id: str) -> ApprovalRecord | None:
        """Read a record by the opaque app request ID."""

    async def compare_and_swap(self, revision: int, replacement: ApprovalRecord) -> bool:
        """Persist the next revision if the previous revision is still current."""


class ApprovalTransport(Protocol):
    """A confidential CIBA transport with a persistent DPoP proof identity."""

    @property
    def proof_key_id(self) -> str:
        """The public thumbprint of the key bound at creation, poll and consume."""

    async def request(self, draft: ApprovalRecord, evidence: str) -> ApprovalAcknowledgment:
        """Submit one frozen action and verified original-call evidence."""

    async def poll(self, request: ApprovalRecord) -> ApprovalPollStatus | ApprovalIssued:
        """Poll and verify the CIBA ID token before exposing a consume token."""

    async def consume(self, request: ApprovalRecord) -> ApprovalExecution:
        """Consume once or recover the execution fence using the original nonce."""


ApprovalEffect = Callable[[ApprovalExecution, bytes], Awaitable[ApprovalEffectResult]]
"""Application callback receiving the execution fence and exact frozen argument bytes."""
