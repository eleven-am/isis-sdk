package isis_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
)

func TestDiscoverRejectsAnIssuerThatDoesNotMatchItsDocument(t *testing.T) {
	impostor := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		_ = json.NewEncoder(response).Encode(map[string]string{"issuer": "https://someone-else.example", "jwks_uri": "https://someone-else.example/jwks", "token_endpoint": "https://someone-else.example/token"})
	}))
	t.Cleanup(impostor.Close)
	if _, err := isis.Discover(context.Background(), impostor.URL); err == nil {
		t.Fatal("a mismatched issuer was accepted")
	}
}

func TestDiscoverFailsWhenTheIssuerIsUnreachable(t *testing.T) {
	if _, err := isis.Discover(t.Context(), "http://127.0.0.1:1"); err == nil {
		t.Fatal("discovery of an unreachable issuer succeeded")
	}
}

func TestLeewayToleratesSmallClockSkewOnly(t *testing.T) {
	w := newWorld(t, isis.WithLeeway(30*time.Second))
	gate := w.issuer.Gate(origin)
	skewed := func(age time.Duration) error {
		claims := w.fake.StandardClaims(origin, -age)
		claims["sub"], claims["subject_type"], claims["credential"] = "user-1", "user", "session"
		_, err := gate.Verify(gateRequest(w.fake.Sign("isis-assertion+jwt", claims)))
		return err
	}
	if err := skewed(10 * time.Second); err != nil {
		t.Fatalf("10s past expiry is inside the leeway: %v", err)
	}
	if err := skewed(2 * time.Minute); err == nil {
		t.Fatal("2m past expiry accepted")
	}
}

func TestInjectedClockDecidesExpiry(t *testing.T) {
	later := time.Now().Add(2 * time.Hour)
	w := newWorld(t, isis.WithClock(func() time.Time { return later }))
	if _, err := w.issuer.Gate(origin).Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err == nil {
		t.Fatal("the issuer clock was ignored")
	}
}

func TestGateToleratesATrailingSlashOnThePublicOrigin(t *testing.T) {
	w := newWorld(t)
	if _, err := w.issuer.Gate(origin + "/").Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatal(err)
	}
}
