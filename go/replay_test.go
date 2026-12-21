package isis

import (
	"fmt"
	"testing"
	"time"
)

func TestReplayStoreRefusesAKeyUntilItsExpiry(t *testing.T) {
	now := time.Now()
	replays := newProofReplays()
	if !replays.remember("key", now.Add(time.Minute), now) {
		t.Fatal("a new key was refused")
	}
	if replays.remember("key", now.Add(time.Minute), now.Add(30*time.Second)) {
		t.Fatal("a key inside its lifetime was accepted twice")
	}
	if !replays.remember("key", now.Add(3*time.Minute), now.Add(2*time.Minute)) {
		t.Fatal("a key past its lifetime was still refused")
	}
}

func TestReplayStoreIsBoundedAndEvictsTheOldestEntryFirst(t *testing.T) {
	now := time.Now()
	replays := newProofReplays()
	for index := range maxRememberedProofs {
		replays.remember(fmt.Sprint(index), now.Add(time.Hour), now)
	}
	if !replays.remember("overflow", now.Add(time.Hour), now) {
		t.Fatal("a new key was refused at capacity")
	}
	if len(replays.entries) != maxRememberedProofs {
		t.Fatalf("the store holds %d entries, want %d", len(replays.entries), maxRememberedProofs)
	}
	if !replays.remember("0", now.Add(time.Hour), now) {
		t.Fatal("the oldest entry was not evicted")
	}
	if replays.remember("overflow", now.Add(time.Hour), now) {
		t.Fatal("a newer entry was evicted before the oldest")
	}
}
