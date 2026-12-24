package isis_test

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

func assertionWithCredentialExp(w world, claim any) string {
	claims := w.fake.StandardClaims(origin, time.Minute)
	claims["sub"], claims["credential"], claims["subject_type"] = "user-1", "session", "user"
	if claim != nil {
		claims["credential_exp"] = claim
	}
	return w.fake.Sign(isistest.TypeAssertion, claims)
}

func TestGateReadsCredentialExpiresFromTheAssertion(t *testing.T) {
	w := newWorld(t)
	deadline := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, deadline.Unix())))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.CredentialExpires.Equal(deadline) {
		t.Fatalf("CredentialExpires %v, want %v", caller.CredentialExpires, deadline)
	}
}

func TestGateLeavesCredentialExpiresZeroWithoutTheClaim(t *testing.T) {
	w := newWorld(t)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.CredentialExpires.IsZero() {
		t.Fatalf("CredentialExpires %v, want zero", caller.CredentialExpires)
	}
}

func TestCallerHasGroup(t *testing.T) {
	caller := isis.Caller{Groups: []string{"staff", "ops"}}
	if !caller.HasGroup("ops") || caller.HasGroup("admin") || (isis.Caller{}).HasGroup("") {
		t.Fatalf("HasGroup wrong for %+v", caller)
	}
}

func TestCanonicalOrigin(t *testing.T) {
	cases := map[string]string{
		"HTTPS://App.Example.com:443/": "https://app.example.com",
		"http://app.example.com:8080":  "http://app.example.com:8080",
		"null":                         "null",
	}
	for raw, want := range cases {
		if got := isis.CanonicalOrigin(raw); got != want {
			t.Errorf("CanonicalOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}

func gateWith(t *testing.T, w world, options ...isis.GateOption) *isis.Gate {
	t.Helper()
	gate, err := w.issuer.Gate(origin, options...)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestGateTrustedProxiesAcceptOnlyListedPeers(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")))
	cases := map[string]bool{"10.1.2.3:4000": true, "[fd00::1]:4000": true, "[::ffff:10.1.2.3]:4000": true, "192.168.1.1:4000": false, "garbage": false}
	for peer, accepted := range cases {
		request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
		request.RemoteAddr = peer
		_, err := gate.Verify(request)
		if accepted && err != nil || !accepted && !errors.Is(err, isis.ErrUntrustedSource) {
			t.Errorf("peer %q: err %v, accepted expected %v", peer, err, accepted)
		}
	}
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.RemoteAddr = "192.168.1.1:4000"
	called := false
	if recorder := serve(gate.Middleware(passthrough(&called)), request); recorder.Code != http.StatusForbidden || called {
		t.Fatalf("status %d, handler called: %v", recorder.Code, called)
	}
}

func TestGateSessionOriginsRefuseOnlyCrossOriginSessions(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithSessionOrigins("https://app.example.com/"))
	service := isis.Caller{Subject: "svc-1", Kind: isis.SubjectService, Credential: isis.CredentialOAuth, Service: &isis.Service{Slug: "reports"}}
	cases := []struct {
		name    string
		caller  isis.Caller
		origin  string
		refused bool
	}{
		{"no origin header", userCaller(), "", false},
		{"allowed origin", userCaller(), "HTTPS://app.example.com:443", false},
		{"other origin", userCaller(), "https://evil.example", true},
		{"null origin", userCaller(), "null", true},
		{"other origin from a bearer caller", service, "https://evil.example", false},
	}
	for _, c := range cases {
		request := gateRequest(w.fake.AssertionFor(origin, c.caller))
		if c.origin != "" {
			request.Header.Set("Origin", c.origin)
		}
		_, err := gate.Verify(request)
		if c.refused != errors.Is(err, isis.ErrCrossOrigin) || (!c.refused && err != nil) {
			t.Errorf("%s: err %v, refused expected %v", c.name, err, c.refused)
		}
	}
}

func TestGateOptionsRejectEmptyLists(t *testing.T) {
	w := newWorld(t)
	if _, err := w.issuer.Gate(origin, isis.WithTrustedProxies()); err == nil {
		t.Fatal("empty proxy list accepted")
	}
	if _, err := w.issuer.Gate(origin, isis.WithSessionOrigins()); err == nil {
		t.Fatal("empty origin list accepted")
	}
}

func TestRequireAnyScopeMetByOneScopeAndChallengeNamesTheFirst(t *testing.T) {
	w := newWorld(t)
	requirement := isis.RequireAnyScope("read", "admin")
	if !requirement.IsMetBy(isis.Caller{Scopes: []string{"admin"}}) || requirement.IsMetBy(isis.Caller{Scopes: []string{"write"}}) || requirement.IsMetBy(isis.Caller{}) {
		t.Fatal("any-of requirement evaluated wrongly")
	}
	if isis.RequireAnyScope().IsMetBy(isis.Caller{Scopes: []string{"read"}}) {
		t.Fatal("an any-of requirement with no scope was met")
	}
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	called := false
	recorder := serve(newResource(t, w).Middleware(passthrough(&called), isis.RequireAnyScope("billing", "admin")), bearerRequest(token))
	want := `Bearer error="insufficient_scope", scope="billing", ` + wantMetadata
	if recorder.Code != http.StatusForbidden || recorder.Header().Get("WWW-Authenticate") != want || called {
		t.Fatalf("status %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}
	recorder = serve(newResource(t, w).Middleware(passthrough(&called), isis.RequireAnyScope("billing", "read")), bearerRequest(token))
	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf("any-of admission: status %d", recorder.Code)
	}
}
