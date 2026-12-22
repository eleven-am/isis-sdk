package isis

import (
	"testing"
	"time"
)

func TestReplayStoreRefusesAKeyUntilItsExpiry(t *testing.T) {
	now := time.Now()
	replays := newProofReplays(maxRememberedProofs)
	remember(t, replays, "key", now.Add(time.Minute), now, true)
	remember(t, replays, "key", now.Add(time.Minute), now.Add(30*time.Second), false)
	remember(t, replays, "key", now.Add(3*time.Minute), now.Add(2*time.Minute), true)
}

func remember(t *testing.T, replays *proofReplays, key string, expires time.Time, now time.Time, want bool) {
	t.Helper()
	fresh, err := replays.remember(key, expires, now)
	if err != nil || fresh != want {
		t.Fatalf("remember(%q) = %v, %v, want %v", key, fresh, err, want)
	}
}

func TestReplayStoreRefusesNewKeysWhenFull(t *testing.T) {
	now := time.Now()
	replays := newProofReplays(2)
	remember(t, replays, "short", now.Add(time.Minute), now, true)
	remember(t, replays, "long", now.Add(time.Hour), now, true)
	if _, err := replays.remember("overflow", now.Add(time.Hour), now); err == nil {
		t.Fatal("a new key was accepted at capacity")
	}
	remember(t, replays, "long", now.Add(time.Hour), now, false)
	remember(t, replays, "after", now.Add(time.Hour), now.Add(2*time.Minute), true)
}

func TestReplayStoreSweepsExpiredEntriesBehindALiveHead(t *testing.T) {
	now := time.Now()
	replays := newProofReplays(3)
	remember(t, replays, "long", now.Add(time.Hour), now, true)
	remember(t, replays, "short", now.Add(time.Minute), now, true)
	remember(t, replays, "medium", now.Add(10*time.Minute), now, true)
	if _, err := replays.remember("early", now.Add(time.Hour), now); err == nil {
		t.Fatal("a new key was accepted at capacity")
	}
	remember(t, replays, "replacement", now.Add(30*time.Second+2*time.Minute), now.Add(2*time.Minute), true)
	remember(t, replays, "long", now.Add(time.Hour), now.Add(2*time.Minute), false)
	remember(t, replays, "next", now.Add(time.Hour), now.Add(3*time.Minute), true)
}

func NewCappedReplayStore(capacity int, now func() time.Time) ReplayStore {
	return clockedReplays{replays: newProofReplays(capacity), now: now}
}
