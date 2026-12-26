package isis_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

func boundRequest(method, target, assertion string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set("X-Isis-Assertion", assertion)
	return request
}

func TestGateChecksTheRequestAgainstTheAssertionBinding(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	assertion := func() string {
		return w.fake.AssertionBoundTo(origin, userCaller(), http.MethodGet, origin+"/library")
	}
	tests := []struct {
		name    string
		request *http.Request
		refused bool
	}{
		{"matching request", boundRequest(http.MethodGet, origin+"/library", assertion()), false},
		{"query string ignored", boundRequest(http.MethodGet, origin+"/library?page=2", assertion()), false},
		{"other method", boundRequest(http.MethodPost, origin+"/library", assertion()), true},
		{"other path", boundRequest(http.MethodGet, origin+"/admin", assertion()), true},
	}
	for _, test := range tests {
		_, err := gate.Verify(test.request)
		if test.refused != (err != nil) || (err != nil && !errors.Is(err, isis.ErrInvalidToken)) {
			t.Errorf("%s: err = %v, refused want %v", test.name, err, test.refused)
		}
	}
}

func TestGateRefusesAnAssertionPresentedTwice(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	assertion := w.fake.AssertionFor(origin, userCaller())
	if _, err := gate.Verify(gateRequest(assertion)); err != nil {
		t.Fatalf("first presentation: %v", err)
	}
	if _, err := gate.Verify(gateRequest(assertion)); !errors.Is(err, isis.ErrInvalidToken) {
		t.Fatalf("second presentation: err = %v, want ErrInvalidToken", err)
	}
}

type fullStore struct{}

func (fullStore) Remember(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("the replay cache is full")
}

func TestGateFailsClosedWhenTheReplayStoreIsFull(t *testing.T) {
	w := newWorld(t, isis.WithReplayStore(fullStore{}))
	_, err := gateOf(t, w.issuer, origin).Verify(gateRequest(w.fake.AssertionFor(origin, userCaller())))
	if !errors.Is(err, isis.ErrReplayUnavailable) {
		t.Fatalf("err = %v, want ErrReplayUnavailable", err)
	}
}

func TestGateRefusesAnAssertionBoundByOnlyOneClaim(t *testing.T) {
	w := newWorld(t)
	for name, claim := range map[string][2]string{
		"htm only": {"htm", http.MethodGet},
		"htu only": {"htu", origin + "/library"},
	} {
		claims := w.fake.StandardClaims(origin, time.Minute)
		claims["sub"], claims["credential"], claims["subject_type"] = "user-1", "session", "user"
		claims[claim[0]] = claim[1]
		_, err := gateOf(t, w.issuer, origin).Verify(boundRequest(http.MethodGet, origin+"/library", w.fake.Sign(isistest.TypeAssertion, claims)))
		if !errors.Is(err, isis.ErrInvalidToken) {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestStandardGateAcceptsTheSameAssertionOnEveryRequest(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(pomeriumProfile(t)))
	gate := gateOf(t, w.issuer, "app.example.com")
	assertion := w.fake.StandardAssertion("", "app.example.com", map[string]any{"sub": "user-1"})
	for attempt := 1; attempt <= 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, origin+"/", nil)
		request.Header.Set(pomeriumHeader, assertion)
		if _, err := gate.Verify(request); err != nil {
			t.Fatalf("request %d: %v", attempt, err)
		}
	}
}

func assertionExpiry(t *testing.T, assertion string) time.Time {
	t.Helper()
	parts := strings.Split(assertion, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Expiry int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return time.Unix(claims.Expiry, 0)
}

func TestGateRemembersAnAssertionThroughTheClockLeeway(t *testing.T) {
	for name, leeway := range map[string]time.Duration{"default": 30 * time.Second, "custom": 15 * time.Second} {
		t.Run(name, func(t *testing.T) {
			store := &scriptedReplays{fresh: true}
			options := []isis.Option{isis.WithReplayStore(store)}
			if name == "custom" {
				options = append(options, isis.WithLeeway(leeway))
			}
			w := newWorld(t, options...)
			assertion := w.fake.AssertionFor(origin, userCaller())
			if _, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertion)); err != nil {
				t.Fatal(err)
			}
			lastAccepted := assertionExpiry(t, assertion).Add(leeway)
			if len(store.expires) != 1 || !store.expires[0].After(lastAccepted) || store.expires[0].After(lastAccepted.Add(time.Second)) {
				t.Fatalf("remembered until %v, want just after the last accepted instant %v", store.expires, lastAccepted)
			}
		})
	}
}

func TestGateRefusesAReplayUpToTheLastInstantTheVerifierAccepts(t *testing.T) {
	const leeway = 15 * time.Second
	clock := newManualClock()
	w := newWorld(t, isis.WithClock(clock.Now), isis.WithLeeway(leeway), isis.WithReplayStore(isis.NewCappedReplayStore(16, clock.Now)))
	assertion := w.fake.AssertionFor(origin, userCaller())
	gate := gateOf(t, w.issuer, origin)
	if _, err := gate.Verify(gateRequest(assertion)); err != nil {
		t.Fatal(err)
	}
	lastAccepted := assertionExpiry(t, assertion).Add(leeway)
	for name, instant := range map[string]time.Time{
		"a second before": lastAccepted.Add(-time.Second),
		"exactly at":      lastAccepted,
	} {
		clock.Advance(instant.Sub(clock.Now()))
		if _, err := gate.Verify(gateRequest(assertion)); !errors.Is(err, isis.ErrInvalidToken) {
			t.Errorf("%s the last accepted instant: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestStrictGateClaims(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	for _, missing := range []string{"htm", "htu", "both", "jti", "empty jti", "empty htm"} {
		t.Run(missing, func(t *testing.T) {
			claims := w.fake.StandardClaims(origin, time.Minute)
			claims["sub"], claims["credential"], claims["subject_type"] = "user-1", "session", "user"
			claims["htm"], claims["htu"] = "GET", origin+"/"
			switch missing {
			case "both":
				delete(claims, "htm")
				delete(claims, "htu")
			case "empty htm":
				claims["htm"] = ""
			case "empty jti":
				claims["jti"] = ""
			default:
				delete(claims, missing)
			}
			if _, err := gate.Verify(gateRequest(w.fake.Sign(isistest.TypeAssertion, claims))); !errors.Is(err, isis.ErrMalformed) {
				t.Fatalf("got %v, want malformed token", err)
			}
		})
	}
}

func TestStrictLeeway(t *testing.T) {
	metadata := isis.IssuerMetadata{Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks"}
	for _, duration := range []time.Duration{0, 30 * time.Second, 30*time.Second + time.Nanosecond} {
		_, err := isis.NewIssuer(metadata, isis.WithLeeway(duration))
		if duration > 30*time.Second {
			if err == nil || !strings.Contains(err.Error(), "clock leeway must be between zero and 30 seconds") {
				t.Fatalf("got %v, want clock leeway configuration error", err)
			}
		} else if err != nil {
			t.Errorf("leeway %s, error %v", duration, err)
		}
	}
}

func TestGatePublicPathPrefix(t *testing.T) {
	w := newWorld(t)
	for _, bad := range []string{"", "/", "//foreign", "/a/", "/a/../b", "/a?b", "/a#x", "/a%2fb", "relative"} {
		if _, err := w.issuer.Gate(origin, isis.WithPublicPathPrefix(bad)); err == nil {
			t.Errorf("accepted invalid prefix %q", bad)
		}
	}
	gate := gateWith(t, w, isis.WithPublicPathPrefix("/apps/books"))
	for _, tc := range []struct {
		path, target string
		accept       bool
	}{
		{"/library?x=1", "/apps/books/library", true},
		{"/library", "/library", false},
		{"/library", "/apps/books/other", false},
		{"/", "/apps/books", true},
		{"/", "/apps/books/", false},
		{"/../admin", "/apps/admin", false},
		{"/%2e%2e/admin", "/apps/admin", false},
		{"library", "/apps/bookslibrary", false},
	} {
		t.Run(tc.path+" to "+tc.target, func(t *testing.T) {
			token := w.fake.AssertionBoundTo(origin, userCaller(), "GET", origin+tc.target)
			req := boundRequest("GET", "/", token)
			req.RequestURI = tc.path
			req.Header.Set("X-Forwarded-Prefix", "/untrusted")
			_, err := gate.Verify(req)
			if tc.accept {
				if err != nil {
					t.Fatalf("got %v, want success", err)
				}
			} else if !errors.Is(err, isis.ErrInvalidToken) || errors.Is(err, isis.ErrMalformed) {
				t.Fatalf("got %v, want target mismatch", err)
			}
		})
	}
}

func TestGateFullReplayCacheReturns503(t *testing.T) {
	w := newWorld(t, isis.WithReplayStore(isis.NewCappedReplayStore(1, time.Now)))
	handler := gateOf(t, w.issuer, origin).Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, want := range []int{204, 503} {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, gateRequest(w.fake.AssertionBoundTo(origin, userCaller(), "GET", origin+"/")))
		if rr.Code != want {
			t.Fatalf("status %d, want %d", rr.Code, want)
		}
	}
}
