package isis_test

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
)

func TestVerifyOptionalTreatsAnAbsentOrEmptyAssertionAsAnonymous(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	empty := gateRequest("")
	empty.Header.Set("X-Isis-Assertion", "")
	empty.Header.Set("X-Isis-User-Id", "")
	for name, request := range map[string]*http.Request{"absent": gateRequest(""), "empty": empty} {
		caller, present, err := gate.VerifyOptional(request)
		if err != nil || present || caller.Subject != "" {
			t.Errorf("%s: caller %+v present %v err %v, want anonymous", name, caller, present, err)
		}
	}
}

func TestVerifyOptionalReturnsTheCallerOfAValidAssertion(t *testing.T) {
	w := newWorld(t)
	caller, present, err := gateOf(t, w.issuer, origin).VerifyOptional(gateRequest(w.fake.AssertionFor(origin, userCaller())))
	if err != nil || !present || caller.Subject != "user-1" {
		t.Fatalf("caller %+v present %v err %v", caller, present, err)
	}
}

func TestVerifyOptionalNeverDowngradesAnInvalidAssertion(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	valid := w.fake.AssertionFor(origin, userCaller())
	cases := map[string]string{
		"garbage":         "not-a-jwt",
		"tampered":        valid[:len(valid)-4] + strings.Repeat("A", 4),
		"wrong audience":  w.fake.AssertionFor("https://other.example.com", userCaller()),
		"wrong signature": strings.Replace(valid, ".", ".x", 2),
	}
	for name, assertion := range cases {
		caller, present, err := gate.VerifyOptional(gateRequest(assertion))
		if !errors.Is(err, isis.ErrInvalidToken) || present || caller.Subject != "" {
			t.Errorf("%s: caller %+v present %v err %v, want ErrInvalidToken", name, caller, present, err)
		}
	}
}

func TestVerifyOptionalRefusesAReplayedAssertion(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	if _, _, err := gate.VerifyOptional(request); err != nil {
		t.Fatal(err)
	}
	if _, present, err := gate.VerifyOptional(request); !errors.Is(err, isis.ErrInvalidToken) || present {
		t.Fatalf("present %v err %v, want a replay refusal", present, err)
	}
}

func TestVerifyOptionalRefusesAnAssertionForAnotherRequest(t *testing.T) {
	w := newWorld(t)
	request := gateRequest(w.fake.AssertionFor(origin, userCaller()))
	request.Method = http.MethodPost
	if _, present, err := gateOf(t, w.issuer, origin).VerifyOptional(request); !errors.Is(err, isis.ErrInvalidToken) || present {
		t.Fatalf("present %v err %v, want ErrInvalidToken", present, err)
	}
}

func TestVerifyOptionalRejectsIdentityHeadersWithoutAnAssertion(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, origin)
	for _, name := range []string{"X-Isis-User-Id", "X-Isis-Scopes", "X_Isis_User_Id"} {
		request := gateRequest("")
		request.Header[name] = []string{"user-1"}
		if _, present, err := gate.VerifyOptional(request); !errors.Is(err, isis.ErrMalformed) || present {
			t.Errorf("%s: present %v err %v, want ErrMalformed", name, present, err)
		}
	}
}

func TestVerifyOptionalChecksThePeerFirst(t *testing.T) {
	w := newWorld(t)
	gate := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")))
	for name, request := range map[string]*http.Request{
		"no assertion":      gateRequest(""),
		"valid assertion":   gateRequest(w.fake.AssertionFor(origin, userCaller())),
		"identity headers":  withHeader(gateRequest(""), "X-Isis-User-Id", "user-1"),
		"invalid assertion": gateRequest("not-a-jwt"),
	} {
		request.RemoteAddr = "192.168.1.1:4000"
		if _, present, err := gate.VerifyOptional(request); !errors.Is(err, isis.ErrUntrustedSource) || present {
			t.Errorf("%s: present %v err %v, want ErrUntrustedSource", name, present, err)
		}
	}
}

func withHeader(request *http.Request, name, value string) *http.Request {
	request.Header.Set(name, value)
	return request
}

func TestOptionalMiddlewareLetsAnonymousRequestsThroughWithVary(t *testing.T) {
	w := newWorld(t)
	var found bool
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		_, found = isis.CallerFrom(request.Context())
	})
	recorder := serve(gateOf(t, w.issuer, origin).OptionalMiddleware(next), gateRequest(""))
	if recorder.Code != http.StatusOK || found {
		t.Fatalf("status %d, caller in context %v", recorder.Code, found)
	}
	if got := recorder.Header().Values("Vary"); strings.Join(got, ",") != "Cookie, Authorization" {
		t.Fatalf("Vary %q, want Cookie, Authorization", got)
	}
}

func TestOptionalMiddlewarePutsAValidCallerInContext(t *testing.T) {
	w := newWorld(t)
	var seen isis.Caller
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		seen, _ = isis.CallerFrom(request.Context())
	})
	recorder := serve(gateOf(t, w.issuer, origin).OptionalMiddleware(next), gateRequest(w.fake.AssertionFor(origin, userCaller())))
	if seen.Subject != "user-1" || recorder.Header().Get("Vary") == "" {
		t.Fatalf("caller %+v, Vary %q", seen, recorder.Header().Get("Vary"))
	}
}

func TestOptionalMiddlewareRefusesWhatTheRequiredMiddlewareRefuses(t *testing.T) {
	w := newWorld(t)
	untrusted := gateWith(t, w, isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")))
	cases := map[string]struct {
		gate    *isis.Gate
		request *http.Request
		status  int
	}{
		"invalid assertion":        {gateOf(t, w.issuer, origin), gateRequest("not-a-jwt"), http.StatusUnauthorized},
		"identity without a proof": {gateOf(t, w.issuer, origin), withHeader(gateRequest(""), "X-Isis-User-Id", "user-1"), http.StatusUnauthorized},
		"untrusted peer":           {untrusted, gateRequest(""), http.StatusForbidden},
	}
	for name, test := range cases {
		test.request.RemoteAddr = "192.168.1.1:4000"
		called := false
		recorder := serve(test.gate.OptionalMiddleware(passthrough(&called)), test.request)
		if recorder.Code != test.status || called {
			t.Errorf("%s: status %d (want %d), handler called %v", name, recorder.Code, test.status, called)
		}
	}
}
