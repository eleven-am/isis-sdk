package isis

import (
	"crypto/sha256"
	"sync"
	"time"
)

const (
	// inactiveTokenTTL is how long a token that isis reported inactive is refused without asking again.
	inactiveTokenTTL = 30 * time.Second
	// inactiveTokenLimit bounds the remembered tokens; when it is full a new one is not remembered.
	inactiveTokenLimit = 4096
)

// inactiveTokens remembers, by SHA-256 of the token, which tokens isis answered were inactive.
// Active answers are never stored, so a revocation takes effect on the next introspection.
type inactiveTokens struct {
	mutex   sync.Mutex
	expires map[[sha256.Size]byte]time.Time
}

func newInactiveTokens() *inactiveTokens {
	return &inactiveTokens{expires: map[[sha256.Size]byte]time.Time{}}
}

// contains reports whether token was recorded inactive and the record has not expired at now.
func (tokens *inactiveTokens) contains(token string, now time.Time) bool {
	tokens.mutex.Lock()
	defer tokens.mutex.Unlock()
	key := sha256.Sum256([]byte(token))
	expiry, found := tokens.expires[key]
	if found && !now.Before(expiry) {
		delete(tokens.expires, key)
		return false
	}
	return found
}

// add records token as inactive until now plus the TTL. Expired records go first; if the cache is
// still full the token is not remembered, so the next request asks isis again.
func (tokens *inactiveTokens) add(token string, now time.Time) {
	tokens.mutex.Lock()
	defer tokens.mutex.Unlock()
	if len(tokens.expires) >= inactiveTokenLimit {
		for key, expiry := range tokens.expires {
			if !now.Before(expiry) {
				delete(tokens.expires, key)
			}
		}
	}
	if len(tokens.expires) >= inactiveTokenLimit {
		return
	}
	tokens.expires[sha256.Sum256([]byte(token))] = now.Add(inactiveTokenTTL)
}
