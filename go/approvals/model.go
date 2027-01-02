package approvals

import (
	"context"
	"errors"
	"time"
)

// Status is an agent-visible result. Pending may mean approval or execution is still in progress.
type Status string

const (
	Pending                Status = "pending"
	Refused                Status = "refused"
	Expired                Status = "expired"
	Completed              Status = "completed"
	FailedBeforeSideEffect Status = "failed_before_side_effect"
	Unknown                Status = "unknown"
)

// Stage is the durable position of an intent.
type Stage string

const (
	Draft    Stage = "draft"
	Waiting  Stage = "waiting"
	Polling  Stage = "polling"
	Issued   Stage = "issued"
	Ready    Stage = "ready"
	Started  Stage = "started"
	Finished Stage = "finished"
)

var (
	// ErrConflict indicates an operation ID was reused for a different frozen request.
	ErrConflict = errors.New("isis approvals: operation conflict")
	// ErrUnavailable indicates an unknown request or a different verified initiator.
	ErrUnavailable = errors.New("isis approvals: request unavailable")
	// ErrInvalidState indicates invalid storage or issuer state.
	ErrInvalidState = errors.New("isis approvals: invalid state")
)

// Binding identifies a verified original grant at one registered resource.
type Binding struct {
	Issuer, ResourceClientID, OwnerID, AssistantID, GrantID string
}

func (binding Binding) valid() bool {
	for _, part := range []string{binding.Issuer, binding.ResourceClientID, binding.OwnerID, binding.AssistantID, binding.GrantID} {
		if len(part) == 0 || len(part) > 2048 {
			return false
		}
	}
	return true
}

// Intent freezes one action. Evidence is intentionally supplied separately and never persisted here.
type Intent struct {
	Initiator          Binding
	OperationID        string
	Arguments          []byte
	What, Why, Preview string
}

// Record persists isolated backend state. Store implementations must protect it as sensitive and
// isolate read snapshots from callers. Version is the optimistic-lock revision, not the action version.
type Record struct {
	RequestID, OperationKey                              string
	Version                                              uint64
	ActionType, ActionVersion, Digest                    string
	Intent                                               Intent
	Stage                                                Stage
	Status                                               Status
	AuthRequestID, ConsumeToken, ProofKeyID, ExecutionID string
	ApprovalExpiry, PollAfter, ExecutionExpiry           time.Time
	PollInterval                                         time.Duration
	Result                                               []byte
}

// Store inserts a draft by its unique operation key, returns a snapshot by request ID, and
// atomically replaces a revision. Create returns the insert or the already committed same-key draft.
// Read returns ErrUnavailable when absent. CompareAndSwap must return false without a write on a
// revision mismatch. A successful write is durable before returning.
type Store interface {
	Create(context.Context, Record) (Record, error)
	Read(context.Context, string) (Record, error)
	CompareAndSwap(ctx context.Context, expectedVersion uint64, next Record) (bool, error)
}

// Acknowledgment contains the issuer's initial handle and scheduling bounds.
type Acknowledgment struct {
	AuthRequestID       string
	ExpiresIn, Interval time.Duration
}

// PollReply carries either a standard CIBA disposition or an already verified consume token.
// Transports must validate the signed ID token, expected audience, subject, action binding and token type.
type PollReply struct {
	Code         string
	ConsumeToken string
}

// Execution is the issuer's consumed approval and exact deadline.
type Execution struct {
	ID        string
	ExpiresAt time.Time
}

// Transport authenticates CIBA operations as the registered resource client.
// Use the same persistent DPoP key at all endpoints and a fresh proof and current nonce per request.
type Transport interface {
	ProofKeyID() string
	Request(ctx context.Context, draft Record, evidence string) (Acknowledgment, error)
	Poll(ctx context.Context, request Record) (PollReply, error)
	Consume(ctx context.Context, request Record) (Execution, error)
}

// EffectResult distinguishes a completed effect from a definite failure before the first side effect.
type EffectResult struct {
	Status Status
	Value  []byte
}

// Effect receives the frozen bytes and opaque execution fence. Returning an error leaves an unknown
// outcome. An effect that can safely recover by ID still must arrange that recovery outside Guard.
type Effect func(context.Context, Execution, []byte) (EffectResult, error)

// Outcome is safe to return to the initiating agent. It contains no OAuth artifacts.
type Outcome struct {
	Status            Status     `json:"status"`
	RequestID         string     `json:"request_id"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	RetryAfterSeconds int        `json:"retry_after_seconds,omitempty"`
	Stage             Stage      `json:"stage"`
	Value             []byte     `json:"value,omitempty"`
}
