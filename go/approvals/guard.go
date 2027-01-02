package approvals

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

// Config names a registered versioned action and its durable dependencies.
type Config struct {
	ActionType, Version string
	Store               Store
	Issuer              Transport
	// Now supplies the clock. It defaults to the approval client clock when available.
	Now func() time.Time
}

// Guard wraps one effect with a persisted approval state machine.
type Guard struct {
	config Config
	effect Effect
}

// NewGuard requires durable storage, a persistent proof identity and the versioned effect.
func NewGuard(config Config, effect Effect) (*Guard, error) {
	if config.Store == nil || config.Issuer == nil || effect == nil || config.Issuer.ProofKeyID() == "" {
		return nil, ErrInvalidState
	}
	if _, err := ActionDigest(config.ActionType, config.Version, nil); err != nil {
		return nil, err
	}
	if config.Now == nil {
		config.Now = time.Now
		if client, ok := config.Issuer.(interface{ ApprovalNow() time.Time }); ok {
			config.Now = client.ApprovalNow
		}
	}
	return &Guard{config: config, effect: effect}, nil
}

// Request freezes the action before contacting Isis. Retries reuse one operation on the same grant.
func (guard *Guard) Request(ctx context.Context, intent Intent, evidence string) (Outcome, error) {
	if evidence == "" {
		return Outcome{}, ErrOwnerRequired
	}
	if !intent.Initiator.valid() || !uuidShape.MatchString(intent.OperationID) ||
		!validDisplay(intent.What) || !validDisplay(intent.Why) {
		return Outcome{}, ErrInvalidState
	}
	draft, err := guard.draft(intent)
	if err != nil {
		return Outcome{}, err
	}
	record, err := guard.config.Store.Create(ctx, draft)
	if err != nil {
		return Outcome{}, err
	}
	if err := record.validate(); err != nil {
		return Outcome{}, err
	}
	if !sameIntent(record, draft) {
		return Outcome{}, ErrConflict
	}
	if record.Stage != Draft {
		return view(record, guard.config.Now()), nil
	}
	sentAt := guard.config.Now()
	ack, err := guard.config.Issuer.Request(ctx, record, evidence)
	if err != nil {
		return Outcome{}, err
	}
	if !uuidShape.MatchString(ack.AuthRequestID) || ack.ExpiresIn < MinLifetimeSeconds*time.Second || ack.ExpiresIn > MaxLifetimeSeconds*time.Second ||
		ack.Interval < InitialPollSeconds*time.Second || ack.Interval > MaxLifetimeSeconds*time.Second {
		return Outcome{}, ErrInvalidState
	}
	next := record
	next.Stage, next.AuthRequestID, next.PollInterval = Waiting, ack.AuthRequestID, ack.Interval
	next.ApprovalExpiry, next.PollAfter = sentAt.Add(ack.ExpiresIn), guard.config.Now().Add(ack.Interval)
	return guard.save(ctx, record, next)
}

func (guard *Guard) draft(intent Intent) (Record, error) {
	digest, err := ActionDigest(guard.config.ActionType, guard.config.Version, intent.Arguments)
	if err != nil {
		return Record{}, err
	}
	id, err := newUUID()
	if err != nil {
		return Record{}, err
	}
	binding := intent.Initiator
	key := framedDigest("isis.approval.operation.v1\x00", []byte(binding.Issuer), []byte(binding.ResourceClientID),
		[]byte(binding.OwnerID), []byte(binding.AssistantID), []byte(binding.GrantID), []byte(guard.config.ActionType), []byte(intent.OperationID))
	intent.Arguments = bytes.Clone(intent.Arguments)
	return Record{RequestID: id, OperationKey: key, ActionType: guard.config.ActionType, ActionVersion: guard.config.Version,
		Stage: Draft, ApprovalExpiry: guard.config.Now().Add(MaxLifetimeSeconds * time.Second), Digest: digest, Intent: intent, ProofKeyID: guard.config.Issuer.ProofKeyID()}, nil
}

func sameIntent(a, b Record) bool {
	return a.OperationKey == b.OperationKey && a.Digest == b.Digest && a.ProofKeyID == b.ProofKeyID &&
		a.ActionType == b.ActionType && a.ActionVersion == b.ActionVersion && a.Intent.Initiator == b.Intent.Initiator &&
		a.Intent.OperationID == b.Intent.OperationID && a.Intent.What == b.Intent.What && a.Intent.Why == b.Intent.Why &&
		a.Intent.Preview == b.Intent.Preview && bytes.Equal(a.Intent.Arguments, b.Intent.Arguments)
}

// Outcome reads an agent-visible result without running the effect. Pass only the binding returned
// by ApprovalGrant on the current verified Gate request, never a body or stored identity.
func (guard *Guard) Outcome(ctx context.Context, requestID string, caller Binding) (Outcome, error) {
	record, err := guard.read(ctx, requestID)
	if err != nil {
		return Outcome{}, err
	}
	if !caller.valid() || record.Intent.Initiator != caller || !guard.owns(record) {
		return Outcome{}, ErrUnavailable
	}
	return view(record, guard.config.Now()), nil
}

// Step advances a due request from the app's trusted worker. Only the winner of a durable start
// transition invokes the effect. Started work is never replayed by Step.
func (guard *Guard) Step(ctx context.Context, requestID string) (Outcome, error) {
	record, err := guard.read(ctx, requestID)
	if err != nil {
		return Outcome{}, err
	}
	if !guard.owns(record) || record.ProofKeyID != guard.config.Issuer.ProofKeyID() {
		return Outcome{}, ErrUnavailable
	}
	switch record.Stage {
	case Draft, Polling, Started, Finished:
		return view(record, guard.config.Now()), nil
	case Waiting:
		return guard.poll(ctx, record)
	case Issued:
		return guard.consume(ctx, record)
	case Ready:
		return guard.start(ctx, record)
	default:
		return Outcome{}, ErrInvalidState
	}
}

// RecoverLost reports an orphaned poll or started effect as unknown. The app must establish that
// the worker owning expectedVersion has stopped before calling this method.
func (guard *Guard) RecoverLost(ctx context.Context, requestID string, expectedVersion uint64) (Outcome, error) {
	record, err := guard.read(ctx, requestID)
	if err != nil {
		return Outcome{}, err
	}
	if !guard.owns(record) || record.Version != expectedVersion || (record.Stage != Polling && record.Stage != Started) {
		return Outcome{}, ErrUnavailable
	}
	return guard.finish(ctx, record, EffectResult{Status: Unknown})
}

func (guard *Guard) owns(record Record) bool {
	return record.ActionType == guard.config.ActionType && record.ActionVersion == guard.config.Version
}

func (guard *Guard) save(ctx context.Context, previous, next Record) (Outcome, error) {
	if err := next.validate(); err != nil {
		return Outcome{}, err
	}
	next.Version = previous.Version + 1
	won, err := guard.config.Store.CompareAndSwap(ctx, previous.Version, next)
	if err != nil {
		return Outcome{}, err
	}
	if !won {
		next, err = guard.read(ctx, previous.RequestID)
		if err != nil {
			return Outcome{}, err
		}
	}
	return view(next, guard.config.Now()), nil
}

func (guard *Guard) finish(ctx context.Context, record Record, result EffectResult) (Outcome, error) {
	next := record
	next.Stage, next.ConsumeToken, next.AuthRequestID, next.Execution = Finished, "", "", nil
	next.Terminal = &TerminalResult{Status: result.Status, Value: bytes.Clone(result.Value)}
	return guard.save(ctx, record, next)
}

func (guard *Guard) claim(ctx context.Context, record Record, stage Stage) (Record, bool, error) {
	next := record
	next.Stage, next.Version = stage, record.Version+1
	won, err := guard.config.Store.CompareAndSwap(ctx, record.Version, next)
	return next, won, err
}

func (guard *Guard) read(ctx context.Context, id string) (Record, error) {
	record, err := guard.config.Store.Read(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if err := record.validate(); err != nil {
		return Record{}, err
	}
	return record, nil
}

func (guard *Guard) current(ctx context.Context, id string) (Outcome, error) {
	record, err := guard.read(ctx, id)
	if err != nil {
		return Outcome{}, err
	}
	return view(record, guard.config.Now()), nil
}

func view(record Record, now time.Time) Outcome {
	result := Outcome{Status: Pending, RequestID: record.RequestID}
	if record.Terminal != nil {
		result.Status, result.Value = record.Terminal.Status, bytes.Clone(record.Terminal.Value)
		return result
	}
	expiry := record.ApprovalExpiry
	retry := max(InitialPollSeconds, int((record.PollAfter.Sub(now)+time.Second-1)/time.Second))
	result.RetryAfterSeconds = &retry
	if record.Stage == Started {
		result.Phase = Executing
		return result
	}
	result.Phase = AwaitingDecision
	if record.Execution != nil {
		expiry = record.Execution.ExpiresAt
	}
	result.ExpiresAt = &expiry
	return result
}

func newUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("isis approvals: could not generate request ID")
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[:4], value[4:6], value[6:8], value[8:10], value[10:]), nil
}
