package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func TestApprovalGuardVectors(t *testing.T) {
	var vectors struct {
		Digests   []struct{ Action, Version, Arguments, Digest string }
		Deadlines []struct {
			Now      int64 `json:"now_ms"`
			Deadline int64 `json:"deadline_ms"`
			Live     bool
		}
		Poll []struct {
			Response   string
			Interval   int
			Next       int `json:"next_interval"`
			Status     Status
			RetryAfter int `json:"retry_after_seconds"`
			NextDelay  int `json:"next_delay_seconds"`
		}
		Consume []struct {
			Response   string
			HTTPStatus int `json:"http_status"`
			Status     Status
		}
	}
	raw, err := os.ReadFile("../../spec/vectors/v1/approval_guard.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Digests {
		got, err := ActionDigest(vector.Action, vector.Version, []byte(vector.Arguments))
		if err != nil || got != vector.Digest {
			t.Errorf("digest %s/%s = %q, want %q (error %v)", vector.Action, vector.Version, got, vector.Digest, err)
		}
	}
	for _, vector := range vectors.Deadlines {
		if live(time.UnixMilli(vector.Deadline), time.UnixMilli(vector.Now)) != vector.Live {
			t.Errorf("wrong deadline at %d", vector.Now)
		}
	}
	for _, vector := range vectors.Poll {
		status, interval := pollDisposition(vector.Response, time.Duration(vector.Interval)*time.Second)
		if status != vector.Status || interval != time.Duration(vector.Next)*time.Second {
			t.Errorf("poll %s = %s/%v", vector.Response, status, interval)
		}
	}
	for _, vector := range vectors.Poll {
		if vector.NextDelay == 0 {
			continue
		}
		t.Run(vector.Response, func(t *testing.T) {
			clock := time.Now()
			client := &vectorIssuer{poll: PollReply{Code: vector.Response, RetryAfter: time.Duration(vector.RetryAfter) * time.Second}}
			guard, store := vectorGuard(t, clock, client, Waiting)
			result, err := guard.Step(t.Context(), "intent")
			if err != nil || result.Status != vector.Status {
				t.Fatalf("poll disposition: %s %v", result.Status, err)
			}
			row, err := store.Read(t.Context(), "intent")
			if err != nil || row.PollAfter.Sub(clock) != time.Duration(vector.NextDelay)*time.Second {
				t.Fatalf("poll scheduled at %v, error %v", row.PollAfter, err)
			}
		})
	}
	for _, vector := range vectors.Consume {
		t.Run(vector.Response, func(t *testing.T) {
			client := &vectorIssuer{consume: &IssuerError{Code: vector.Response, HTTPStatus: vector.HTTPStatus}}
			guard, _ := vectorGuard(t, time.Now(), client, Issued)
			result, err := guard.Step(t.Context(), "intent")
			if result.Status != vector.Status || (err != nil) != (vector.Status == Pending) {
				t.Fatalf("consume result %s: %v", result.Status, err)
			}
		})
	}

}

type vectorIssuer struct {
	testApprovalTransport
	poll    PollReply
	consume error
}

func (issuer *vectorIssuer) Poll(context.Context, Record) (PollReply, error) { return issuer.poll, nil }
func (issuer *vectorIssuer) Consume(context.Context, Record) (Execution, error) {
	return Execution{}, issuer.consume
}
func vectorGuard(t *testing.T, clock time.Time, issuer Transport, stage Stage) (*Guard, Store) {
	t.Helper()
	row := Record{RequestID: "intent", ActionType: "profile.open", ActionVersion: "1", Stage: stage, ProofKeyID: issuer.ProofKeyID(),
		AuthRequestID: "b5e85de8-f651-4fde-a056-480c1ff68fa4", ApprovalExpiry: clock.Add(time.Minute),
		PollAfter: clock, PollInterval: InitialPollSeconds * time.Second}
	if stage == Issued {
		row.ConsumeToken = "fixture"
		row.AuthRequestID = ""
	}
	store := &testApprovalStore{rows: map[string]Record{row.RequestID: row}}
	guard, err := NewGuard(Config{ActionType: row.ActionType, Version: row.ActionVersion, Store: store, Issuer: issuer, Now: func() time.Time { return clock }},
		func(context.Context, Execution, []byte) (EffectResult, error) {
			return EffectResult{}, errors.New("unexpected effect")
		})
	if err != nil {
		t.Fatal(err)
	}
	return guard, store
}
