package isis_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const origin = "https://app.example.com"

func gateRequest(assertion string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	if assertion != "" {
		request.Header.Set("X-Isis-Assertion", assertion)
	}
	return request
}

func TestGateVerifiesAssertionIntoCaller(t *testing.T) {
	w := newWorld(t)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(w.fake.AssertionFor(origin, userCaller())))
	if err != nil {
		t.Fatal(err)
	}
	if caller.Subject != "user-1" || caller.Kind != isis.SubjectUser || caller.Credential != isis.CredentialSession || caller.ClientID != "web" {
		t.Fatalf("unexpected caller %+v", caller)
	}
	if !caller.HasScope("write") || caller.HasScope("admin") || len(caller.Groups) != 1 {
		t.Fatalf("scopes or groups wrong: %+v", caller)
	}
	if caller.Person == nil || caller.Person.Email != "ada@example.com" || !caller.Person.EmailVerified || caller.Person.FamilyName != "Lovelace" {
		t.Fatalf("person wrong: %+v", caller.Person)
	}
	if caller.TokenID == "" || caller.Expires.Before(time.Now()) {
		t.Fatalf("token id or expiry missing: %+v", caller)
	}
}

func TestGateVerifiesServiceAssertion(t *testing.T) {
	w := newWorld(t)
	service := isis.Caller{Subject: "svc-1", Kind: isis.SubjectService, Credential: isis.CredentialOAuth, ClientID: "svc", Scopes: []string{"read"}, Service: &isis.Service{Name: "Reports", Slug: "reports", OwnerID: "owner-1"}}
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(w.fake.AssertionFor(origin, service)))
	if err != nil {
		t.Fatal(err)
	}
	if caller.Kind != isis.SubjectService || caller.Service == nil || caller.Service.Slug != "reports" || caller.Service.OwnerID != "owner-1" || caller.Person != nil {
		t.Fatalf("service caller wrong: %+v", caller)
	}
}

func TestGateMiddlewareRefusesPlainHeadersWithoutAssertion(t *testing.T) {
	w := newWorld(t)
	request := gateRequest("")
	request.Header.Set("X-Isis-User-Id", "user-1")
	request.Header.Set("X-Isis-Subject-Type", "user")
	request.Header.Set("X-Isis-Scopes", "admin")
	called := false
	recorder := serve(gateOf(t, w.issuer, origin).Middleware(passthrough(&called)), request)
	if recorder.Code != http.StatusUnauthorized || called {
		t.Fatalf("status %d, handler called: %v", recorder.Code, called)
	}
	if _, err := gateOf(t, w.issuer, origin).Verify(request); !errors.Is(err, isis.ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential, got %v", err)
	}
}

func TestGateMiddlewarePutsCallerInContext(t *testing.T) {
	w := newWorld(t)
	var seen isis.Caller
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		seen, _ = isis.CallerFrom(request.Context())
	})
	serve(gateOf(t, w.issuer, origin).Middleware(next), gateRequest(w.fake.AssertionFor(origin, userCaller())))
	if seen.Subject != "user-1" {
		t.Fatalf("caller not in context: %+v", seen)
	}
}

func TestGateRejectsForgedAndMismatchedAssertions(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	expired := w.fake.StandardClaims(origin, -time.Hour)
	expired["sub"] = "user-1"
	wrongIssuer := w.fake.StandardClaims(origin, time.Minute)
	wrongIssuer["iss"], wrongIssuer["sub"] = "https://elsewhere.example", "user-1"
	future := w.fake.StandardClaims(origin, time.Minute)
	future["nbf"], future["iat"], future["sub"] = time.Now().Add(time.Hour).Unix(), time.Now().Add(time.Hour).Unix(), "user-1"
	cases := map[string]struct {
		assertion string
		want      error
	}{
		"wrong audience":        {w.fake.AssertionFor("https://other.example.com", userCaller()), isis.ErrAudience},
		"wrong type":            {w.fake.AccessToken(isistest.AccessToken{Resource: origin, Caller: userCaller()}), isis.ErrWrongType},
		"expired":               {w.fake.Sign(isistest.TypeAssertion, expired), isis.ErrExpired},
		"wrong issuer":          {w.fake.Sign(isistest.TypeAssertion, wrongIssuer), isis.ErrIssuerMismatch},
		"not yet valid":         {w.fake.Sign(isistest.TypeAssertion, future), isis.ErrNotYetValid},
		"alg none":              {unsignedAssertion(w.fake), isis.ErrMalformed},
		"hs256 with public key": {hmacAssertion(w.fake), isis.ErrMalformed},
		"garbage":               {"not-a-jwt", isis.ErrMalformed},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := gate.Verify(gateRequest(test.assertion))
			if !errors.Is(err, test.want) || !errors.Is(err, isis.ErrInvalidToken) {
				t.Fatalf("expected %v wrapped in ErrInvalidToken, got %v", test.want, err)
			}
		})
	}
}

func TestGateRejectsTamperedSignature(t *testing.T) {
	w := newWorld(t)
	assertion := w.fake.AssertionFor(origin, userCaller())
	tampered := assertion[:len(assertion)-4] + "AAAA"
	if _, err := gateOf(t, w.issuer, origin).Verify(gateRequest(tampered)); !errors.Is(err, isis.ErrSignature) {
		t.Fatalf("expected ErrSignature, got %v", err)
	}
}

func TestGateRefetchesKeysOnceForRotatedKey(t *testing.T) {
	w := newWorld(t, isis.WithKeyRefetchInterval(shortKeyInterval))
	gate := gateOf(t, w.issuer, origin)
	if _, err := gate.Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatal(err)
	}
	before := w.fake.JWKSFetches()
	w.fake.RotateKey()
	time.Sleep(2 * shortKeyInterval)
	if _, err := gate.Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatalf("rotated key refused: %v", err)
	}
	if fetched := w.fake.JWKSFetches() - before; fetched != 1 {
		t.Fatalf("expected one refetch, saw %d", fetched)
	}
}

func TestGateReportsUnavailableKeysAsServiceUnavailable(t *testing.T) {
	w := newWorld(t)
	assertion := w.fake.AssertionFor(origin, userCaller())
	w.fake.Close()
	called := false
	recorder := serve(gateOf(t, w.issuer, origin).Middleware(passthrough(&called)), gateRequest(assertion))
	if recorder.Code != http.StatusServiceUnavailable || called {
		t.Fatalf("status %d", recorder.Code)
	}
}

func unsignedAssertion(fake *isistest.Server) string {
	segment := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	claims := fake.StandardClaims(origin, time.Minute)
	claims["sub"] = "attacker"
	return segment(`{"alg":"none","typ":"isis-assertion+jwt"}`) + "." + segment(jsonOf(claims)) + "."
}

func hmacAssertion(fake *isistest.Server) string {
	segment := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	claims := fake.StandardClaims(origin, time.Minute)
	claims["sub"] = "attacker"
	signing := segment(`{"alg":"HS256","typ":"isis-assertion+jwt"}`) + "." + segment(jsonOf(claims))
	mac := hmac.New(sha256.New, fake.PublicKeyPEM())
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
