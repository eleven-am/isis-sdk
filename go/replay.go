package isis

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"
)

const maxRememberedProofs = 65536

type ReplayStore interface {
	Remember(ctx context.Context, key string, expires time.Time) (bool, error)
}

type rememberedProof struct {
	key     string
	expires time.Time
}

type proofReplays struct {
	mu             sync.Mutex
	capacity       int
	order          *list.List
	entries        map[string]*list.Element
	earliestExpiry time.Time
}

var processReplays = newProofReplays(maxRememberedProofs)

var errReplayCacheFull = errors.New("the replay cache is full")

func newProofReplays(capacity int) *proofReplays {
	return &proofReplays{capacity: capacity, order: list.New(), entries: map[string]*list.Element{}}
}

type clockedReplays struct {
	replays *proofReplays
	now     func() time.Time
}

func (store clockedReplays) Remember(_ context.Context, key string, expires time.Time) (bool, error) {
	return store.replays.remember(key, expires, store.now())
}

func (replays *proofReplays) remember(key string, expires time.Time, now time.Time) (bool, error) {
	replays.mu.Lock()
	defer replays.mu.Unlock()
	replays.dropExpiredHead(now)
	if element, found := replays.entries[key]; found {
		if element.Value.(rememberedProof).expires.After(now) {
			return false, nil
		}
		replays.forget(element)
	}
	if replays.order.Len() >= replays.capacity {
		replays.sweep(now)
	}
	if replays.order.Len() >= replays.capacity {
		return false, errReplayCacheFull
	}
	replays.entries[key] = replays.order.PushBack(rememberedProof{key: key, expires: expires})
	if !replays.earliestExpiry.IsZero() && expires.Before(replays.earliestExpiry) {
		replays.earliestExpiry = expires
	}
	return true, nil
}

func (replays *proofReplays) dropExpiredHead(now time.Time) {
	for oldest := replays.order.Front(); oldest != nil && !oldest.Value.(rememberedProof).expires.After(now); oldest = replays.order.Front() {
		replays.forget(oldest)
	}
}

func (replays *proofReplays) sweep(now time.Time) {
	if now.Before(replays.earliestExpiry) {
		return
	}
	replays.earliestExpiry = time.Time{}
	for element := replays.order.Front(); element != nil; {
		next := element.Next()
		expires := element.Value.(rememberedProof).expires
		switch {
		case !expires.After(now):
			replays.forget(element)
		case replays.earliestExpiry.IsZero() || expires.Before(replays.earliestExpiry):
			replays.earliestExpiry = expires
		}
		element = next
	}
}

func (replays *proofReplays) forget(element *list.Element) {
	delete(replays.entries, element.Value.(rememberedProof).key)
	replays.order.Remove(element)
}
