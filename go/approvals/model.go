package approvals

import (
	"context"
	"errors"
	"time"
)

// Status is an agent-visible result. Pending may mean approval or execution is still in progress.
type Status string

const (
	// Pending awaits a decision or effect outcome.
	Pending Status = "pending"
	// Refused means authority was denied.
	Refused Status = "refused"
	// Expired means execution did not start before the deadline.
	Expired Status = "expired"
	// Completed means the effect completed.
	Completed Status = "completed"
	// FailedBeforeSideEffect means the effect definitively failed before any side effect.
	FailedBeforeSideEffect Status = "failed_before_side_effect"
	// Unknown means execution or a one-time response may have been lost.
	Unknown Status = "unknown"
)

// Stage is the durable position of an intent.
type Stage string

const (
	// Draft is saved before contacting the issuer.
	Draft Stage = "draft"
	// Waiting is scheduled for a CIBA poll.
	Waiting Stage = "waiting"
	// Polling is claimed by one polling worker.
	Polling Stage = "polling"
	// Issued has a verified consume token.
	Issued Stage = "issued"
	// Ready has a durable execution fence.
	Ready Stage = "ready"
	// Started may already have started an effect.
	Started Stage = "started"
	// Finished has a terminal disposition.
	Finished Stage = "finished"
)

var (
	// ErrConflict indicates an operation ID was reused for a different frozen request.
	ErrConflict = errors.New("isis approvals: operation conflict")
	// ErrUnavailable indicates an unknown request or a different verified initiator.
	ErrUnavailable = errors.New("isis approvals: request unavailable")
	// ErrOwnerRequired indicates the verified caller has no approval evidence.
	ErrOwnerRequired = errors.New("isis approvals: owner required")
	// ErrActionNotEnabled indicates the resource has not registered this approval action.
	ErrActionNotEnabled = errors.New("isis approvals: action not enabled")
	// ErrInvalidState indicates invalid storage or issuer state.
	ErrInvalidState = errors.New("isis approvals: invalid state")
)

// Binding identifies a verified original grant at one registered resource.
type Binding struct {
	// Issuer is the original token issuer.
	Issuer string
	// ResourceClientID is the confidential resource API client.
	ResourceClientID string
	// OwnerID is the human subject.
	OwnerID string
	// AssistantID is the acting assistant OAuth client.
	AssistantID string
	// GrantID identifies the original resource grant.
	GrantID string
}

func (binding Binding) valid() bool {
	for _, part := range []string{binding.Issuer, binding.ResourceClientID, binding.OwnerID, binding.AssistantID, binding.GrantID} {
		if len(part) == 0 || len(part) > maxBindingBytes {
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
	// RequestID is the app-generated opaque identifier.
	RequestID string
	// OperationKey deduplicates one operation under the original grant and action.
	OperationKey string
	// Version is the optimistic-lock revision.
	Version uint64
	// ActionType identifies the registered action.
	ActionType string
	// ActionVersion identifies the argument encoding and implementation version.
	ActionVersion string
	// Digest commits to the frozen, normalized arguments.
	Digest string
	// Intent contains the arguments, display text and original grant identity.
	Intent Intent
	// Stage determines which state-specific fields are meaningful.
	Stage Stage
	// Terminal is populated only at Finished.
	Terminal *TerminalResult
	// AuthRequestID is the backend-only CIBA handle.
	AuthRequestID string
	// ConsumeToken authorizes a single online consume.
	ConsumeToken string
	// ProofKeyID is the persistent DPoP key's public thumbprint.
	ProofKeyID string
	// Execution is the issuer's fence and deadline, present at Ready and Started.
	Execution *Execution
	// ApprovalExpiry is the estimated poll deadline for an unconsumed intent.
	ApprovalExpiry time.Time
	// PollAfter is the earliest time the worker may poll again.
	PollAfter time.Time
	// PollInterval is the base CIBA poll interval.
	PollInterval time.Duration
}

// TerminalResult exists only for a finished record.
type TerminalResult struct {
	Status Status
	Value  []byte
}

func (record Record) validate() error {
	unconsumed := record.Terminal == nil && record.Execution == nil && !record.ApprovalExpiry.IsZero()
	switch record.Stage {
	case Draft:
		if unconsumed && record.AuthRequestID == "" && record.ConsumeToken == "" {
			return nil
		}
	case Waiting, Polling:
		if unconsumed && uuidShape.MatchString(record.AuthRequestID) && record.ConsumeToken == "" && !record.PollAfter.IsZero() {
			return nil
		}
	case Issued:
		if unconsumed && record.ConsumeToken != "" {
			return nil
		}
	case Ready, Started:
		if record.Terminal == nil && record.Execution != nil && uuidShape.MatchString(record.Execution.ID) && !record.Execution.ExpiresAt.IsZero() {
			return nil
		}
	case Finished:
		if record.Terminal != nil && terminal(record.Terminal.Status) && record.Execution == nil {
			return nil
		}
	}
	return ErrInvalidState
}

func terminal(status Status) bool {
	switch status {
	case Refused, Expired, Completed, FailedBeforeSideEffect, Unknown:
		return true
	default:
		return false
	}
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

// DecisionMethod is the signed way the owner approved the request.
type DecisionMethod string

const (
	// Passkey uses a phishing-resistant passkey.
	Passkey DecisionMethod = "passkey"
	// TOTP uses a time-based one-time code.
	TOTP DecisionMethod = "totp"
	// EmailCode uses a code delivered to the owner's email.
	EmailCode DecisionMethod = "email_code"
)

// PollReply carries either a standard CIBA disposition or an already verified consume token.
// Transports must validate the signed ID token, expected audience, subject, action binding and token type.
type PollReply struct {
	Code         string
	ConsumeToken string
	Method       DecisionMethod
	RetryAfter   time.Duration
}

// Execution is the issuer's consumed approval and exclusive start deadline.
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

// Effect receives the worker context, frozen bytes and opaque execution fence. The issuer
// deadline applies to starting, and the worker context still controls cancellation. An error leaves an unknown
// outcome. An effect that can safely recover by ID still must arrange that recovery outside Guard.
type Effect func(context.Context, Execution, []byte) (EffectResult, error)

// Phase describes a pending outcome without exposing durable stages.
type Phase string

const (
	// AwaitingStart covers the time before the app has claimed the effect.
	AwaitingStart Phase = "awaiting_start"
	// Executing means the app has claimed the effect and may be running it.
	Executing Phase = "executing"
)

// Outcome is safe to return to the initiating agent and contains no OAuth artifacts.
// A pending AwaitingStart outcome has an expiry and retry interval. A pending
// Executing outcome has a retry interval and no expiry. Terminal outcomes omit
// the phase, expiry and retry interval.
type Outcome struct {
	Status            Status     `json:"status"`
	RequestID         string     `json:"request_id"`
	Phase             Phase      `json:"phase,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	RetryAfterSeconds *int       `json:"retry_after_seconds,omitempty"`
	Value             []byte     `json:"value,omitempty"`
}
