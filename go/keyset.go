package isis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	defaultKeyMaxAge          = 5 * time.Minute
	defaultKeyRefetchInterval = 30 * time.Second
	defaultKeyExpiry          = 10 * time.Minute
	maxKeySetBytes            = 1 << 20
)

type keySnapshot struct {
	keys      []jose.JSONWebKey
	fetchedAt time.Time
	version   uint64
}

type keyFetch struct {
	done     chan struct{}
	snapshot keySnapshot
	err      error
}

type keySet struct {
	uri         string
	client      *http.Client
	algorithms  []jose.SignatureAlgorithm
	maxAge      time.Duration
	minInterval time.Duration
	expiry      time.Duration

	mu          sync.Mutex
	snapshot    keySnapshot
	attemptedAt time.Time
	lastErr     error
	inflight    *keyFetch
}

func newKeySet(uri string, client *http.Client, algorithms []jose.SignatureAlgorithm, maxAge time.Duration, minInterval time.Duration, expiry time.Duration) *keySet {
	return &keySet{uri: uri, client: client, algorithms: algorithms, maxAge: maxAge, minInterval: minInterval, expiry: expiry}
}

func (set *keySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	signed, err := jose.ParseSigned(raw, set.algorithms)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return set.verify(ctx, signed)
}

func (set *keySet) verify(ctx context.Context, signed *jose.JSONWebSignature) ([]byte, error) {
	known, err := set.held(ctx)
	if err != nil {
		return nil, err
	}
	payload, verifyErr := known.verify(signed)
	if verifyErr == nil {
		return payload, nil
	}
	refetched, err := set.fetch(ctx, known)
	if err != nil {
		return nil, err
	}
	if refetched.version == known.version {
		return nil, verifyErr
	}
	return refetched.verify(signed)
}

func (snapshot keySnapshot) verify(signed *jose.JSONWebSignature) ([]byte, error) {
	if len(signed.Signatures) != 1 {
		return nil, fmt.Errorf("%w: expected one signature", ErrMalformed)
	}
	header := signed.Signatures[0].Header
	keyID := header.KeyID
	for _, key := range snapshot.candidates(keyID) {
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		if payload, err := signed.Verify(key.Key); err == nil {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("%w: no published key verifies the signature (kid %q)", ErrSignature, keyID)
}

func (snapshot keySnapshot) candidates(keyID string) []jose.JSONWebKey {
	if keyID != "" {
		return (&jose.JSONWebKeySet{Keys: snapshot.keys}).Key(keyID)
	}
	if len(snapshot.keys) == 1 {
		return snapshot.keys
	}
	return nil
}

func (set *keySet) held(ctx context.Context) (keySnapshot, error) {
	set.mu.Lock()
	current := set.snapshot
	set.mu.Unlock()
	if current.version != 0 && time.Since(current.fetchedAt) < set.maxAge {
		return current, nil
	}
	refreshed, err := set.fetch(ctx, current)
	switch {
	case refreshed.version == 0 && err != nil:
		return keySnapshot{}, err
	case refreshed.version == 0:
		return keySnapshot{}, fmt.Errorf("%w: no key set has been fetched", ErrKeysUnavailable)
	case time.Since(refreshed.fetchedAt) >= set.expiry:
		return keySnapshot{}, fmt.Errorf("%w: the key set was last fetched %s ago, past its expiry of %s", ErrKeysUnavailable, time.Since(refreshed.fetchedAt).Round(time.Second), set.expiry)
	}
	return refreshed, nil
}

func (set *keySet) fetch(ctx context.Context, observed keySnapshot) (keySnapshot, error) {
	set.mu.Lock()
	if set.snapshot.version != observed.version {
		current := set.snapshot
		set.mu.Unlock()
		return current, nil
	}
	pending := set.inflight
	if pending == nil {
		if !set.mayAttempt() {
			current, lastErr := set.snapshot, set.lastErr
			set.mu.Unlock()
			return current, lastErr
		}
		pending = &keyFetch{done: make(chan struct{})}
		set.inflight = pending
		set.attemptedAt = time.Now()
		go set.download(pending)
	}
	set.mu.Unlock()
	select {
	case <-pending.done:
		return pending.snapshot, pending.err
	case <-ctx.Done():
		return keySnapshot{}, fmt.Errorf("%w: %v", ErrKeysUnavailable, ctx.Err())
	}
}

func (set *keySet) mayAttempt() bool {
	return set.attemptedAt.IsZero() || time.Now().Sub(set.attemptedAt) >= set.minInterval
}

func (set *keySet) download(pending *keyFetch) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	keys, err := set.read(ctx)
	set.mu.Lock()
	if err == nil {
		set.snapshot = keySnapshot{keys: keys, fetchedAt: time.Now(), version: set.snapshot.version + 1}
	}
	set.lastErr = err
	set.inflight = nil
	pending.snapshot, pending.err = set.snapshot, err
	set.mu.Unlock()
	close(pending.done)
}

func (set *keySet) read(ctx context.Context) ([]jose.JSONWebKey, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, set.uri, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeysUnavailable, err)
	}
	response, err := set.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeysUnavailable, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: key set endpoint answered %d", ErrKeysUnavailable, response.StatusCode)
	}
	var published jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(response.Body, maxKeySetBytes)).Decode(&published); err != nil {
		return nil, fmt.Errorf("%w: key set unreadable: %v", ErrKeysUnavailable, err)
	}
	if len(published.Keys) == 0 {
		return nil, fmt.Errorf("%w: key set is empty", ErrKeysUnavailable)
	}
	return published.Keys, nil
}
