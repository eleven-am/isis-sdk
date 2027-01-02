package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestApprovalGuardRecoversConsumptionAndStartsOneEffect(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	client := &testApprovalTransport{deadline: clock.Add(300 * time.Second)}
	store := &testApprovalStore{rows: map[string]Record{}}
	config := Config{ActionType: "profile.open", Version: "1", Store: store, Issuer: client, Now: func() time.Time { return clock }}
	var calls atomic.Int32
	effect := func(_ context.Context, execution Execution, args []byte) (EffectResult, error) {
		calls.Add(1)
		if execution.ID != testExecutionID || string(args) != "shopping" {
			t.Error("effect received a different execution or arguments")
		}
		return EffectResult{Status: Completed}, nil
	}
	guard, err := NewGuard(config, effect)
	if err != nil {
		t.Fatal(err)
	}
	caller := Binding{"https://issuer.example.test", "test-resource", "test-owner", "test-assistant", "test-grant"}
	input := Intent{Initiator: caller, OperationID: "c4cd1515-ace7-4281-80fd-e245467af305", Arguments: []byte("shopping"), What: "Open Shopping", Why: "Read a receipt"}
	first, err := guard.Request(t.Context(), input, "fixture-evidence")
	if err != nil || first.Status != Pending {
		t.Fatalf("request: %v, %v", first, err)
	}
	again, err := guard.Request(t.Context(), input, "fresh-fixture-evidence")
	if err != nil || again.RequestID != first.RequestID || client.requests != 1 {
		t.Fatalf("request retry: %v, %v", again, err)
	}
	foreign := caller
	foreign.GrantID = "another-grant"
	if _, err := guard.Outcome(t.Context(), first.RequestID, foreign); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("foreign collect: %v", err)
	}
	clock = clock.Add(5 * time.Second)
	assertStage(t, store, guard, first.RequestID, Issued)
	client.loseConsumeResponse = true
	if _, err := guard.Step(t.Context(), first.RequestID); err == nil {
		t.Fatal("consume failure was swallowed")
	}
	restarted, err := NewGuard(config, effect)
	if err != nil {
		t.Fatal(err)
	}
	assertStage(t, store, restarted, first.RequestID, Ready)
	ready, err := store.Read(t.Context(), first.RequestID)
	if err != nil || ready.Execution == nil || ready.Execution.ID != testExecutionID ||
		!ready.Execution.ExpiresAt.Equal(client.deadline) {
		t.Fatalf("consume retry did not retain the original execution fence and deadline: %v", err)
	}
	var workers sync.WaitGroup
	for _, worker := range []*Guard{guard, restarted} {
		workers.Go(func() {
			if _, err := worker.Step(context.Background(), first.RequestID); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	result, err := guard.Outcome(t.Context(), first.RequestID, caller)
	if err != nil || result.Status != Completed || calls.Load() != 1 {
		t.Fatalf("final: %v, count %d, error %v", result, calls.Load(), err)
	}
}

func TestStartedEffectOutlivesApprovalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deadline := time.Now().Add(time.Second)
		guard := readyGuard(t, time.Now(), deadline)
		assertPendingPhase(t, guard, Ready)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		guard.config.Now = time.Now
		guard.effect = func(effectContext context.Context, execution Execution, _ []byte) (EffectResult, error) {
			if effectContext != ctx {
				t.Error("effect did not receive the worker context")
			}
			assertPendingPhase(t, guard, Started)
			time.Sleep(time.Until(execution.ExpiresAt) + time.Millisecond)
			assertPendingPhase(t, guard, Started)
			if err := effectContext.Err(); err != nil {
				return EffectResult{}, err
			}
			return EffectResult{Status: Completed}, nil
		}
		result, err := guard.Step(ctx, "intent")
		if err != nil || result.Status != Completed {
			t.Fatalf("effect after deadline: %v, %v", result.Status, err)
		}
	})
}

func TestApprovalGuardRechecksDeadlineAfterStartClaim(t *testing.T) {
	clock := time.Now()
	deadline := clock.Add(time.Second)
	guard := readyGuard(t, clock, deadline)
	guard.config.Now = func() time.Time { return clock }
	guard.config.Store = startHookStore{Store: guard.config.Store, afterStart: func() { clock = deadline }}
	result, err := guard.Step(t.Context(), "intent")
	if err != nil || result.Status != Expired {
		t.Fatalf("effect after start claim deadline: %v, %v", result.Status, err)
	}
}

func TestStartedEffectObservesWorkerCancellation(t *testing.T) {
	clock := time.Now()
	guard := readyGuard(t, clock, clock.Add(time.Minute))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	guard.effect = func(effectContext context.Context, _ Execution, _ []byte) (EffectResult, error) {
		cancel()
		<-effectContext.Done()
		return EffectResult{}, effectContext.Err()
	}
	if _, err := guard.Step(ctx, "intent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("worker cancellation: %v", err)
	}
}

func readyGuard(t *testing.T, now, deadline time.Time) *Guard {
	t.Helper()
	guard, store := vectorGuard(t, now, &testApprovalTransport{}, Ready)
	row, err := store.Read(t.Context(), "intent")
	if err != nil {
		t.Fatal(err)
	}
	row.Digest, err = ActionDigest(row.ActionType, row.ActionVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	row.Execution = &Execution{ID: testExecutionID, ExpiresAt: deadline}
	row.Intent.Initiator = readyBinding
	row.Version++
	if saved, err := store.CompareAndSwap(t.Context(), row.Version-1, row); !saved || err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	return guard
}

var readyBinding = Binding{"https://issuer.example.test", "client", "owner", "assistant", "grant"}

func assertPendingPhase(t *testing.T, guard *Guard, stage Stage) {
	t.Helper()
	raw, err := os.ReadFile("../../spec/vectors/v1/approval_guard.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Pending map[Stage]struct {
			Phase        Phase `json:"phase"`
			HasExpiresAt bool  `json:"has_expires_at"`
		} `json:"pending_outcomes"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	want := vectors.Pending[stage]
	outcome, err := guard.Outcome(t.Context(), "intent", readyBinding)
	if err != nil || outcome.Status != Pending || outcome.Phase != want.Phase ||
		(outcome.ExpiresAt != nil) != want.HasExpiresAt || outcome.RetryAfterSeconds == nil {
		t.Fatalf("%s outcome: %+v, %v", stage, outcome, err)
	}
}

type startHookStore struct {
	Store
	afterStart func()
}

func (store startHookStore) CompareAndSwap(ctx context.Context, revision uint64, next Record) (bool, error) {
	won, err := store.Store.CompareAndSwap(ctx, revision, next)
	if won && next.Stage == Started {
		store.afterStart()
	}
	return won, err
}

type testApprovalStore struct {
	mu   sync.Mutex
	rows map[string]Record
}

func NewTestApprovalStore() Store {
	return &testApprovalStore{rows: map[string]Record{}}
}

func cloneTestRecord(record Record) Record {
	record.Intent.Arguments = bytes.Clone(record.Intent.Arguments)
	if record.Execution != nil {
		execution := *record.Execution
		record.Execution = &execution
	}
	if record.Terminal != nil {
		result := *record.Terminal
		result.Value = bytes.Clone(result.Value)
		record.Terminal = &result
	}
	return record
}

func (store *testApprovalStore) Create(_ context.Context, draft Record) (Record, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, record := range store.rows {
		if record.OperationKey == draft.OperationKey {
			return cloneTestRecord(record), nil
		}
	}
	store.rows[draft.RequestID] = cloneTestRecord(draft)
	return cloneTestRecord(draft), nil
}
func (store *testApprovalStore) Read(_ context.Context, id string) (Record, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if value, ok := store.rows[id]; ok {
		return cloneTestRecord(value), nil
	}
	return Record{}, ErrUnavailable
}
func (store *testApprovalStore) CompareAndSwap(_ context.Context, revision uint64, next Record) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if previous, ok := store.rows[next.RequestID]; !ok || previous.Version != revision {
		return false, nil
	}
	store.rows[next.RequestID] = cloneTestRecord(next)
	return true, nil
}

const testExecutionID = "960e94a6-a2a5-4fad-9a7a-f09b6339ce80"

type testApprovalTransport struct {
	requests            int
	deadline            time.Time
	loseConsumeResponse bool
}

func (client *testApprovalTransport) ProofKeyID() string { return "fixture-key" }
func (client *testApprovalTransport) Request(context.Context, Record, string) (Acknowledgment, error) {
	client.requests++
	return Acknowledgment{"034492e9-3cc3-4ee9-acce-2885f3c78391", 300 * time.Second, 5 * time.Second}, nil
}
func (client *testApprovalTransport) Poll(context.Context, Record) (PollReply, error) {
	return PollReply{ConsumeToken: "fixture-consume"}, nil
}
func (client *testApprovalTransport) Consume(context.Context, Record) (Execution, error) {
	if client.loseConsumeResponse {
		client.loseConsumeResponse = false
		return Execution{}, errors.New("synthetic transport loss")
	}
	return Execution{ID: testExecutionID, ExpiresAt: client.deadline}, nil
}

func TestApprovalGuardDoesNotStartAfterDeadlineOrReplayUncertainWork(t *testing.T) {
	deadline := time.Unix(1_800_000_300, 0)
	digest, err := ActionDigest("profile.open", "1", []byte("shopping"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		stage   Stage
		now     time.Time
		proof   string
		recover bool
		want    Status
		refuse  bool
	}{
		{name: "expiry is exclusive", stage: Ready, now: deadline, proof: "fixture-key", want: Expired},
		{name: "proof key changed", stage: Ready, now: deadline.Add(-time.Second), proof: "another-key", refuse: true},
		{name: "worker lost after start", stage: Started, now: deadline.Add(-time.Second), proof: "fixture-key", recover: true, want: Unknown},
		{name: "worker lost during poll", stage: Polling, now: deadline.Add(-time.Second), proof: "fixture-key", recover: true, want: Unknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const id = "synthetic-intent"
			record := Record{
				RequestID: id, ActionType: "profile.open", ActionVersion: "1", Digest: digest,
				Stage: test.stage, Version: 2, ProofKeyID: test.proof,
				ApprovalExpiry: deadline, PollAfter: test.now, AuthRequestID: "b5e85de8-f651-4fde-a056-480c1ff68fa4",
				Intent: Intent{Arguments: []byte("shopping")},
			}
			if test.stage == Ready || test.stage == Started {
				record.Execution = &Execution{ID: testExecutionID, ExpiresAt: deadline}
			}
			store := &testApprovalStore{rows: map[string]Record{id: record}}
			guard, err := NewGuard(Config{
				ActionType: record.ActionType, Version: record.ActionVersion, Store: store,
				Issuer: &testApprovalTransport{}, Now: func() time.Time { return test.now },
			}, func(context.Context, Execution, []byte) (EffectResult, error) {
				t.Fatal("effect must not run")
				return EffectResult{}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := guard.Step(t.Context(), id)
			if test.refuse {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("changed proof key: got %v, want refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if test.recover {
				if result.Status != Pending {
					t.Fatalf("unrecovered state: got %s, want pending", result.Status)
				}
				if _, err := guard.RecoverLost(t.Context(), id, record.Version-1); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("recovered a stale revision: %v", err)
				}
				result, err = guard.RecoverLost(t.Context(), id, record.Version)
			}
			if err != nil || result.Status != test.want {
				t.Fatalf("got %s, want %s: %v", result.Status, test.want, err)
			}
		})
	}
}

func assertStage(t *testing.T, store Store, guard *Guard, id string, want Stage) {
	t.Helper()
	if _, err := guard.Step(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	row, err := store.Read(t.Context(), id)
	if err != nil || row.Stage != want {
		t.Fatalf("stage %s, want %s: %v", row.Stage, want, err)
	}
}
