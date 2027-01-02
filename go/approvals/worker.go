package approvals

import (
	"context"
)

func (guard *Guard) poll(ctx context.Context, record Record) (Outcome, error) {
	now := guard.config.Now()
	if !live(record.ApprovalExpiry, now) {
		return guard.finish(ctx, record, EffectResult{Status: Expired})
	}
	if now.Before(record.PollAfter) {
		return view(record, now), nil
	}
	claimed, won, err := guard.claim(ctx, record, Polling)
	if err != nil || !won {
		return view(record, now), err
	}
	reply, err := guard.config.Issuer.Poll(ctx, claimed)
	if err != nil {
		return guard.finish(ctx, claimed, EffectResult{Status: Unknown})
	}
	if reply.Code != "" {
		status, interval := pollDisposition(reply.Code, claimed.PollInterval)
		if status != Pending {
			return guard.finish(ctx, claimed, EffectResult{Status: status})
		}
		next := claimed
		next.Stage, next.PollInterval, next.PollAfter = Waiting, interval, guard.config.Now().Add(interval)
		return guard.save(ctx, claimed, next)
	}
	if reply.ConsumeToken == "" {
		return guard.finish(ctx, claimed, EffectResult{Status: Unknown})
	}
	next := claimed
	next.Stage, next.ConsumeToken = Issued, reply.ConsumeToken
	return guard.save(ctx, claimed, next)
}

func (guard *Guard) consume(ctx context.Context, record Record) (Outcome, error) {
	if !live(record.ApprovalExpiry, guard.config.Now()) {
		return guard.finish(ctx, record, EffectResult{Status: Expired})
	}
	execution, err := guard.config.Issuer.Consume(ctx, record)
	if err != nil {
		return view(record, guard.config.Now()), err
	}
	if !uuidShape.MatchString(execution.ID) || execution.ExpiresAt.IsZero() {
		return Outcome{}, ErrInvalidState
	}
	next := record
	next.Stage, next.ExecutionID, next.ExecutionExpiry, next.ConsumeToken = Ready, execution.ID, execution.ExpiresAt, ""
	return guard.save(ctx, record, next)
}

func (guard *Guard) start(ctx context.Context, record Record) (Outcome, error) {
	now := guard.config.Now()
	if !live(record.ExecutionExpiry, now) {
		return guard.finish(ctx, record, EffectResult{Status: Expired})
	}
	digest, err := ActionDigest(record.ActionType, record.ActionVersion, record.Intent.Arguments)
	if err != nil || digest != record.Digest || !uuidShape.MatchString(record.ExecutionID) {
		return Outcome{}, ErrInvalidState
	}
	claimed, won, err := guard.claim(ctx, record, Started)
	if err != nil || !won {
		return view(record, now), err
	}
	if !live(claimed.ExecutionExpiry, guard.config.Now()) {
		return guard.finish(ctx, claimed, EffectResult{Status: Expired})
	}
	execution := Execution{ID: claimed.ExecutionID, ExpiresAt: claimed.ExecutionExpiry}
	result, err := guard.effect(ctx, execution, claimed.Intent.Arguments)
	if err != nil || (result.Status != Completed && result.Status != FailedBeforeSideEffect) {
		result = EffectResult{Status: Unknown}
	}
	return guard.finish(ctx, claimed, result)
}
