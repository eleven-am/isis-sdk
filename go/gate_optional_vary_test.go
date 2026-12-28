package isis_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

func TestVerifyOptionalIgnoresTheVaryHintWithoutIdentity(t *testing.T) {
	w := newWorld(t)
	request := gateRequest("")
	request.Header.Set("X-Isis-Vary", "Cookie, Authorization")
	request.Header.Set("X-Isis-User-Id", "")
	request.Header.Set("X-Isis-Other", "anything")
	caller, present, err := gateOf(t, w.issuer, origin).VerifyOptional(request)
	if err != nil || present {
		t.Fatalf("caller %+v present %v err %v, want anonymous", caller, present, err)
	}
}

func TestVerifyOptionalRefusesAnIdentityHeaderSentTwiceWhenOnlyTheFirstIsEmpty(t *testing.T) {
	w := newWorld(t)
	request := gateRequest("")
	request.Header["X-Isis-User-Id"] = []string{"", "user-1"}
	if _, present, err := gateOf(t, w.issuer, origin).VerifyOptional(request); !errors.Is(err, isis.ErrMalformed) || present {
		t.Fatalf("present %v err %v, want ErrMalformed", present, err)
	}
}

func TestVerifyOptionalRefusesAnExpiredAssertion(t *testing.T) {
	w := newWorld(t)
	claims := w.fake.StandardClaims(origin, -time.Hour)
	claims["sub"] = "user-1"
	request := gateRequest(w.fake.Sign(isistest.TypeAssertion, claims))
	if _, present, err := gateOf(t, w.issuer, origin).VerifyOptional(request); !errors.Is(err, isis.ErrExpired) || present {
		t.Fatalf("present %v err %v, want ErrExpired", present, err)
	}
}

func TestVerifyOptionalRefusesAnAssertionBoundToAnotherURL(t *testing.T) {
	w := newWorld(t)
	request := boundRequest(http.MethodGet, origin+"/library", w.fake.AssertionBoundTo(origin, userCaller(), http.MethodGet, origin+"/admin"))
	if _, present, err := gateOf(t, w.issuer, origin).VerifyOptional(request); !errors.Is(err, isis.ErrInvalidToken) || present {
		t.Fatalf("present %v err %v, want ErrInvalidToken", present, err)
	}
}

func TestOptionalMiddlewareVariesEveryRefusalOnTheCredentials(t *testing.T) {
	w := newWorld(t)
	called := false
	recorder := serve(gateOf(t, w.issuer, origin).OptionalMiddleware(passthrough(&called)), gateRequest("not-a-jwt"))
	if recorder.Code != http.StatusUnauthorized || called {
		t.Fatalf("status %d, handler called %v", recorder.Code, called)
	}
	if got := strings.Join(recorder.Result().Header.Values("Vary"), "|"); got != "Cookie, Authorization" {
		t.Fatalf("Vary %q, want Cookie, Authorization", got)
	}
}

func TestOptionalMiddlewareMergesWithTheVaryTheApplicationSets(t *testing.T) {
	w := newWorld(t)
	cases := map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"set": {func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Vary", "Accept-Language")
			response.WriteHeader(http.StatusOK)
		}, "Accept-Language, Cookie, Authorization"},
		"added before a body write": {func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Add("Vary", "Accept-Language")
			response.Header().Add("Vary", "cookie")
			_, _ = response.Write([]byte("ok"))
		}, "Accept-Language, cookie, Authorization"},
		"no write at all": {func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Vary", "Accept-Language")
		}, "Accept-Language, Cookie, Authorization"},
		"wildcard": {func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Vary", "*")
		}, "*"},
	}
	for name, test := range cases {
		recorder := serve(gateOf(t, w.issuer, origin).OptionalMiddleware(test.handler), gateRequest(""))
		if got := strings.Join(recorder.Result().Header.Values("Vary"), "|"); got != test.want {
			t.Errorf("%s: Vary %q, want %q", name, got, test.want)
		}
	}
}
