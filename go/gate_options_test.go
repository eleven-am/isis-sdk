package isis_test

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
)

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
	cases := map[string]bool{
		"10.1.2.3:4000": true, "10.1.2.3": true, "[fd00::1]:4000": true, "fd00::1": true,
		"[::ffff:10.1.2.3]:4000": true, "fd00::1%eth0": true, "[fd00::1%eth0]:4000": true,
		"192.168.1.1:4000": false, "fe80::1%eth0": false, "garbage": false, "": false,
	}
	for peer, accepted := range cases {
		request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
		request.RemoteAddr = peer
		_, err := gate.Verify(request)
		if accepted && err != nil || !accepted && !errors.Is(err, isis.ErrUntrustedSource) {
			t.Errorf("peer %q: err %v, accepted expected %v", peer, err, accepted)
		}
	}
}

func TestGateTrustedProxiesIgnoreForwardedForHeaders(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")))
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.RemoteAddr = "192.168.1.1:4000"
	request.Header.Set("X-Forwarded-For", "10.0.0.5")
	request.Header.Set("Forwarded", "for=10.0.0.5")
	if _, err := gate.Verify(request); !errors.Is(err, isis.ErrUntrustedSource) {
		t.Fatalf("err %v, want ErrUntrustedSource", err)
	}
}

func TestGateChecksThePeerBeforeTheAssertion(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")))
	request := gateRequest("")
	request.RemoteAddr = "192.168.1.1:4000"
	if _, err := gate.Verify(request); !errors.Is(err, isis.ErrUntrustedSource) {
		t.Fatalf("untrusted peer without an assertion: err %v, want ErrUntrustedSource", err)
	}
	request.RemoteAddr = "10.0.0.1:4000"
	if _, err := gate.Verify(request); !errors.Is(err, isis.ErrNoCredential) {
		t.Fatalf("trusted peer without an assertion: err %v, want ErrNoCredential", err)
	}
}

func TestGateMiddlewareAnswers403ForUntrustedPeersAndCrossOrigin(t *testing.T) {
	w := newWorld(t)
	untrusted := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")))
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.RemoteAddr = "192.168.1.1:4000"
	called := false
	if recorder := serve(untrusted.Middleware(passthrough(&called)), request); recorder.Code != http.StatusForbidden || called {
		t.Fatalf("untrusted peer: status %d, handler called: %v", recorder.Code, called)
	}
	crossOrigin := gateWith(t, w, isis.WithSessionOrigins(origin))
	request = gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.Header.Set("Origin", "https://evil.example")
	if recorder := serve(crossOrigin.Middleware(passthrough(&called)), request); recorder.Code != http.StatusForbidden || called {
		t.Fatalf("cross origin: status %d, handler called: %v", recorder.Code, called)
	}
}

func TestGateSessionOriginsRefuseOnlyCrossOriginSessions(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithSessionOrigins("https://app.example.com/", "null"))
	service := isis.Caller{Subject: "svc-1", Kind: isis.SubjectService, Credential: isis.CredentialOAuth, Service: &isis.Service{Slug: "reports"}}
	cases := []struct {
		name    string
		caller  isis.Caller
		origin  string
		refused bool
	}{
		{"no origin header", userCaller(), "", false},
		{"allowed origin", userCaller(), "HTTPS://app.example.com:443", false},
		{"listed null origin", userCaller(), "null", false},
		{"other origin", userCaller(), "https://evil.example", true},
		{"other port", userCaller(), "https://app.example.com:8443", true},
		{"other origin from a bearer caller", service, "https://evil.example", false},
	}
	for _, c := range cases {
		request := gateRequest(w.fake.AssertionFor(origin, c.caller))
		if c.origin != "" {
			request.Header.Set("Origin", c.origin)
		}
		caller, err := gate.Verify(request)
		if c.refused != errors.Is(err, isis.ErrCrossOrigin) || (!c.refused && err != nil) {
			t.Errorf("%s: err %v, refused expected %v", c.name, err, c.refused)
		}
		if c.refused && caller.Subject != "" {
			t.Errorf("%s: a refused request returned the caller %+v", c.name, caller)
		}
	}
	unlisted := gateWith(t, w, isis.WithSessionOrigins("https://app.example.com"))
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.Header.Set("Origin", "null")
	if _, err := unlisted.Verify(request); !errors.Is(err, isis.ErrCrossOrigin) {
		t.Errorf("an unlisted null origin: err %v, want ErrCrossOrigin", err)
	}
}

func TestGateOptionsRejectInvalidConfiguration(t *testing.T) {
	w := newWorld(t)
	options := map[string]isis.GateOption{
		"no proxies":           isis.WithTrustedProxies(),
		"zero prefix":          isis.WithTrustedProxies(netip.Prefix{}),
		"mapped IPv6 prefix":   isis.WithTrustedProxies(netip.MustParsePrefix("::ffff:10.0.0.0/104")),
		"no origins":           isis.WithSessionOrigins(),
		"origin with a path":   isis.WithSessionOrigins("https://a.example/x"),
		"origin with a query":  isis.WithSessionOrigins("https://a.example?x=1"),
		"origin with fragment": isis.WithSessionOrigins("https://a.example#x"),
		"not an http origin":   isis.WithSessionOrigins("ftp://a.example"),
		"no scheme":            isis.WithSessionOrigins("a.example"),
	}
	for name, option := range options {
		if _, err := w.issuer.Gate(origin, option); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
