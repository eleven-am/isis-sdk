package isis_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	shortKeyMaxAge   = 300 * time.Millisecond
	shortKeyInterval = 100 * time.Millisecond
)

func shortKeyWindows() []isis.Option {
	return []isis.Option{isis.WithKeyMaxAge(shortKeyMaxAge), isis.WithKeyRefetchInterval(shortKeyInterval)}
}

func verifyingResource(t *testing.T, options ...isis.Option) (world, *isis.Resource) {
	t.Helper()
	w := newWorld(t, options...)
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI})
	if err != nil {
		t.Fatal(err)
	}
	return w, resource
}

func freshToken(w world) string {
	return w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: userCaller(), Lifetime: 3 * time.Hour})
}

func forgedAccessToken(t *testing.T, fake *isistest.Server, keyID string) string {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: private, KeyID: keyID}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(isistest.TypeAccessToken)),
	)
	if err != nil {
		t.Fatal(err)
	}
	claims := fake.StandardClaims(resourceURI, time.Hour)
	claims["sub"] = "attacker"
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestRotatedOutKeyStopsVerifyingOnceTheCacheExpires(t *testing.T) {
	w, resource := verifyingResource(t, shortKeyWindows()...)
	token := freshToken(w)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	w.fake.RotateKey()
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrSignature) {
		t.Fatalf("a token signed by a rotated-out key still verifies: %v", err)
	}
}

func TestForgedTokensCauseOneKeySetFetchPerInterval(t *testing.T) {
	w, resource := verifyingResource(t, isis.WithKeyRefetchInterval(300*time.Millisecond), isis.WithKeyMaxAge(time.Hour), isis.WithKeyExpiry(2*time.Hour))
	if _, err := resource.Verify(bearerRequest(freshToken(w))); err != nil {
		t.Fatal(err)
	}
	var forged []string
	for range 20 {
		forged = append(forged, forgedAccessToken(t, w.fake, "forged"))
	}
	time.Sleep(350 * time.Millisecond)
	const interval = 300 * time.Millisecond
	before := w.fake.JWKSFetches()
	started := time.Now()
	for _, token := range forged {
		if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrSignature) {
			t.Fatalf("forged token: %v", err)
		}
	}
	allowed := 1 + int(time.Since(started)/interval)
	if fetched := w.fake.JWKSFetches() - before; fetched > allowed {
		t.Fatalf("20 forged tokens caused %d key set fetches, at most %d are allowed in the time they took", fetched, allowed)
	}
}

func TestFrozenClaimClockDoesNotFreezeTheKeyCache(t *testing.T) {
	frozen := time.Now()
	w, resource := verifyingResource(t, isis.WithClock(func() time.Time { return frozen }), isis.WithKeyRefetchInterval(shortKeyInterval))
	if _, err := resource.Verify(bearerRequest(freshToken(w))); err != nil {
		t.Fatal(err)
	}
	w.fake.RotateKey()
	rotated := freshToken(w)
	time.Sleep(2 * shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(rotated)); err != nil {
		t.Fatalf("a key published after the refetch interval was refused: %v", err)
	}
}

func TestKeySetIsNotRefetchedInsideItsMaxAge(t *testing.T) {
	w, resource := verifyingResource(t, isis.WithKeyMaxAge(time.Hour), isis.WithKeyExpiry(2*time.Hour))
	token := freshToken(w)
	for range 3 {
		if _, err := resource.Verify(bearerRequest(token)); err != nil {
			t.Fatal(err)
		}
	}
	if fetched := w.fake.JWKSFetches(); fetched != 1 {
		t.Fatalf("the key set was fetched %d times inside its max age", fetched)
	}
}

func TestKeySetIsRefetchedOnceItsMaxAgeHasPassed(t *testing.T) {
	w, resource := verifyingResource(t, shortKeyWindows()...)
	token := freshToken(w)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	if fetched := w.fake.JWKSFetches(); fetched != 2 {
		t.Fatalf("expected one refetch after the max age, saw %d fetches", fetched)
	}
}

func TestOutageKeepsVerifyingWithTheLastFetchedKeys(t *testing.T) {
	w, resource := verifyingResource(t, shortKeyWindows()...)
	token := freshToken(w)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	w.fake.Close()
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatalf("an outage after a successful fetch stopped verification: %v", err)
	}
}

func TestOutageRefusesOnceTheKeySetPassesItsExpiry(t *testing.T) {
	w, resource := verifyingResource(t, isis.WithKeyMaxAge(shortKeyMaxAge), isis.WithKeyRefetchInterval(shortKeyInterval), isis.WithKeyExpiry(2*shortKeyMaxAge))
	token := freshToken(w)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	w.fake.Close()
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatalf("an outage inside the key expiry stopped verification: %v", err)
	}
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrKeysUnavailable) {
		t.Fatalf("keys past their expiry still verify during an outage: %v", err)
	}
}

func TestOutageStillRefusesATokenTheHeldKeysDoNotCover(t *testing.T) {
	w, resource := verifyingResource(t, shortKeyWindows()...)
	if _, err := resource.Verify(bearerRequest(freshToken(w))); err != nil {
		t.Fatal(err)
	}
	w.fake.Close()
	time.Sleep(shortKeyInterval + 50*time.Millisecond)
	if _, err := resource.Verify(bearerRequest(forgedAccessToken(t, w.fake, "forged"))); !errors.Is(err, isis.ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable for an unknown key during an outage, got %v", err)
	}
}

func TestKeyNeverFetchedIsUnavailable(t *testing.T) {
	w, resource := verifyingResource(t)
	token := freshToken(w)
	w.fake.Close()
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable, got %v", err)
	}
}

func TestSuccessfulFetchWithoutAKeyRefusesIt(t *testing.T) {
	w, resource := verifyingResource(t, shortKeyWindows()...)
	token := freshToken(w)
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
	w.fake.RotateKey()
	time.Sleep(shortKeyMaxAge + shortKeyInterval)
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrSignature) {
		t.Fatalf("a key the issuer removed still verifies: %v", err)
	}
}

func TestConcurrentVerificationsShareOneKeySetFetch(t *testing.T) {
	w, resource := verifyingResource(t)
	token := freshToken(w)
	var group sync.WaitGroup
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := resource.Verify(bearerRequest(token)); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if fetched := w.fake.JWKSFetches(); fetched != 1 {
		t.Fatalf("16 concurrent verifications caused %d fetches", fetched)
	}
}

func TestDiscoverRefusesAMaxAgeShorterThanTheRefetchInterval(t *testing.T) {
	fake := isistest.NewServer(t)
	_, err := isis.Discover(t.Context(), fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests(), isis.WithKeyMaxAge(10*time.Second), isis.WithKeyRefetchInterval(time.Minute))
	if err == nil {
		t.Fatal("a key max age below the refetch interval was accepted")
	}
}

func TestIssuerRefusesANegativeLeeway(t *testing.T) {
	fake := isistest.NewServer(t)
	_, err := isis.Discover(t.Context(), fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests(), isis.WithLeeway(-time.Second))
	if err == nil || !strings.Contains(err.Error(), "clock leeway") {
		t.Fatalf("Discover with a leeway of -1s: err = %v, want a refusal naming the clock leeway", err)
	}
}

func TestIssuerAcceptsAZeroLeeway(t *testing.T) {
	fake := isistest.NewServer(t)
	if _, err := isis.Discover(t.Context(), fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests(), isis.WithLeeway(0)); err != nil {
		t.Fatalf("Discover with a leeway of 0: err = %v, want nil", err)
	}
}

func TestIssuerRefusesAKeyExpiryShorterThanTheKeyMaxAge(t *testing.T) {
	fake := isistest.NewServer(t)
	_, err := isis.Discover(t.Context(), fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests(), isis.WithKeyMaxAge(time.Hour), isis.WithKeyExpiry(time.Minute))
	if err == nil {
		t.Fatal("a key expiry below the key max age was accepted")
	}
}
