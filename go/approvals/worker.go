package approvals

import (
	"context"
	"errors"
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
	if err != nil {
		return Outcome{}, err
	}
	if !won {
		return guard.current(ctx, record.RequestID)
	}
	reply, err := guard.config.Issuer.Poll(ctx, claimed)
	if err != nil {
		return guard.finishWithCause(ctx, claimed, err)
	}
	if reply.Code != "" {
		status, interval := pollDisposition(reply.Code, claimed.PollInterval)
		if status != Pending {
			return guard.finish(ctx, claimed, EffectResult{Status: status})
		}
		next := claimed
		next.Stage, next.PollInterval, next.PollAfter = Waiting, interval, guard.config.Now().Add(max(interval, reply.RetryAfter))
		return guard.save(ctx, claimed, next)
	}
	if reply.ConsumeToken == "" {
		return guard.finish(ctx, claimed, EffectResult{Status: Unknown})
	}
	next := claimed
	next.Stage, next.ConsumeToken, next.AuthRequestID = Issued, reply.ConsumeToken, ""
	return guard.save(ctx, claimed, next)
}

func (guard *Guard) consume(ctx context.Context, record Record) (Outcome, error) {
	if !live(record.ApprovalExpiry, guard.config.Now()) {
		return guard.finish(ctx, record, EffectResult{Status: Expired})
	}
	execution, err := guard.config.Issuer.Consume(ctx, record)
	if err != nil {
		var issuer *IssuerError
		if errors.As(err, &issuer) && issuer.HTTPStatus < 500 {
			return guard.finish(ctx, record, EffectResult{Status: consumeDisposition(issuer.Code)})
		}
		if errors.Is(err, ErrInvalidState) || errors.Is(err, ErrUnavailable) {
			return guard.finishWithCause(ctx, record, err)
		}
		return view(record, guard.config.Now()), err
	}
	if !uuidShape.MatchString(execution.ID) || execution.ExpiresAt.IsZero() {
		return guard.finishWithCause(ctx, record, ErrInvalidState)
	}
	next := record
	next.Stage, next.Execution, next.ConsumeToken = Ready, &execution, ""
	return guard.save(ctx, record, next)
}

func (guard *Guard) start(ctx context.Context, record Record) (Outcome, error) {
	now := guard.config.Now()
	if !live(record.Execution.ExpiresAt, now) {
		return guard.finish(ctx, record, EffectResult{Status: Expired})
	}
	digest, err := ActionDigest(record.ActionType, record.ActionVersion, record.Intent.Arguments)
	if err != nil || digest != record.Digest || !uuidShape.MatchString(record.Execution.ID) {
		return Outcome{}, ErrInvalidState
	}
	claimed, won, err := guard.claim(ctx, record, Started)
	if err != nil {
		return Outcome{}, err
	}
	if !won {
		return guard.current(ctx, record.RequestID)
	}
	if !live(claimed.Execution.ExpiresAt, guard.config.Now()) {
		return guard.finish(ctx, claimed, EffectResult{Status: Expired})
	}
	execution := Execution{ID: claimed.Execution.ID, ExpiresAt: claimed.Execution.ExpiresAt}
	effectCtx, cancel := context.WithDeadline(ctx, execution.ExpiresAt)
	defer cancel()
	result, err := guard.effect(effectCtx, execution, claimed.Intent.Arguments)
	if err != nil {
		return guard.finishWithCause(ctx, claimed, err)
	}
	if result.Status != Completed && result.Status != FailedBeforeSideEffect {
		return guard.finishWithCause(ctx, claimed, ErrInvalidState)
	}
	return guard.finish(ctx, claimed, result)
}

func (guard *Guard) finishWithCause(ctx context.Context, record Record, cause error) (Outcome, error) {
	outcome, err := guard.finish(ctx, record, EffectResult{Status: Unknown})
	return outcome, errors.Join(err, cause)
}
