// Package storetest exercises application implementations of approvals.Store.
package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/eleven-am/isis-sdk/go/approvals"
)

// Run checks a fresh, empty store. The factory can register cleanup on t.
func Run(t *testing.T, newStore func(t *testing.T) approvals.Store) {
	t.Helper()
	ctx := t.Context()
	store := newStore(t)
	draft := approvals.Record{
		RequestID: "8a49ddeb-732f-4ecf-878d-c7e1d8185f86", OperationKey: "fixture-operation",
		ActionType: "profile.open", ActionVersion: "1", ProofKeyID: "fixture-key",
		Stage: approvals.Draft, ApprovalExpiry: time.Unix(1_800_000_300, 0).UTC(),
		Intent: approvals.Intent{
			Initiator:   approvals.Binding{Issuer: "https://issuer.example.test", ResourceClientID: "client", OwnerID: "owner", AssistantID: "assistant", GrantID: "grant"},
			OperationID: "60eeeeb1-d8e4-42c0-9204-dd06ccb45b85", Arguments: []byte("fixture"),
			What: "Open profile", Why: "Read a receipt",
		},
	}
	var err error
	draft.Digest, err = approvals.ActionDigest(draft.ActionType, draft.ActionVersion, draft.Intent.Arguments)
	if err != nil {
		t.Fatal(err)
	}
	inserted, err := store.Create(ctx, draft)
	if err != nil || !sameRecord(inserted, draft) {
		t.Fatal("Create did not return the inserted draft")
	}
	draft.Intent.Arguments[0] = 'D'
	assertRead(t, ctx, store, draftWithFreshArguments(draft))
	inserted.Intent.Arguments[0] = 'X'
	assertRead(t, ctx, store, draftWithFreshArguments(draft))

	current := draftWithFreshArguments(draft)
	current.Version++
	current.Stage = approvals.Waiting
	current.AuthRequestID = "475dd844-a8ca-4072-a407-e92b364fd6c1"
	current.PollAfter = current.ApprovalExpiry.Add(-time.Minute)
	current.PollInterval = 5 * time.Second
	if won, err := store.CompareAndSwap(ctx, draft.Version, current); err != nil || !won {
		t.Fatal("CompareAndSwap did not commit the matching revision")
	}
	current.Intent.Arguments[0] = 'C'
	current = draftWithFreshArguments(current)
	assertRead(t, ctx, store, current)
	duplicate := draftWithFreshArguments(draft)
	duplicate.RequestID = "fbbae1db-b9cb-4144-8ab3-53f79ac80bad"
	existing, err := store.Create(ctx, duplicate)
	if err != nil || !sameRecord(existing, current) {
		t.Fatal("Create did not return the already-committed same-key row")
	}
	existing.Intent.Arguments[0] = 'X'
	current = draftWithFreshArguments(current)
	snapshot := assertRead(t, ctx, store, current)
	snapshot.Intent.Arguments[0] = 'X'
	current = draftWithFreshArguments(current)
	stale := current
	stale.Version++
	stale.PollAfter = stale.PollAfter.Add(time.Second)
	if won, err := store.CompareAndSwap(ctx, draft.Version, stale); err != nil || won {
		t.Fatal("CompareAndSwap did not refuse the stale revision")
	}
	assertRead(t, ctx, store, current)
	if _, err := store.Read(ctx, duplicate.RequestID); !errors.Is(err, approvals.ErrUnavailable) {
		t.Fatal("Read did not report the missing request as unavailable")
	}
}

func draftWithFreshArguments(record approvals.Record) approvals.Record {
	record.Intent.Arguments = []byte("fixture")
	return record
}

func assertRead(t *testing.T, ctx context.Context, store approvals.Store, want approvals.Record) approvals.Record {
	t.Helper()
	got, err := store.Read(ctx, want.RequestID)
	if err != nil || !sameRecord(got, want) {
		t.Fatal("Read did not return the committed record")
	}
	return got
}

func sameRecord(got, want approvals.Record) bool {
	got.ApprovalExpiry = got.ApprovalExpiry.UTC()
	got.PollAfter = got.PollAfter.UTC()
	return reflect.DeepEqual(got, want)
}
