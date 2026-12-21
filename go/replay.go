package isis

import (
	"container/list"
	"sync"
	"time"
)

const maxRememberedProofs = 65536

type rememberedProof struct {
	key     string
	expires time.Time
}

type proofReplays struct {
	mu      sync.Mutex
	order   *list.List
	entries map[string]*list.Element
}

var processReplays = newProofReplays()

func newProofReplays() *proofReplays {
	return &proofReplays{order: list.New(), entries: map[string]*list.Element{}}
}

func (replays *proofReplays) remember(key string, expires time.Time, now time.Time) bool {
	replays.mu.Lock()
	defer replays.mu.Unlock()
	replays.dropExpired(now)
	if element, found := replays.entries[key]; found {
		if element.Value.(rememberedProof).expires.After(now) {
			return false
		}
		replays.forget(element)
	}
	for replays.order.Len() >= maxRememberedProofs {
		replays.forget(replays.order.Front())
	}
	replays.entries[key] = replays.order.PushBack(rememberedProof{key: key, expires: expires})
	return true
}

func (replays *proofReplays) dropExpired(now time.Time) {
	for oldest := replays.order.Front(); oldest != nil && !oldest.Value.(rememberedProof).expires.After(now); oldest = replays.order.Front() {
		replays.forget(oldest)
	}
}

func (replays *proofReplays) forget(element *list.Element) {
	delete(replays.entries, element.Value.(rememberedProof).key)
	replays.order.Remove(element)
}
