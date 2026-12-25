package isis_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

type outageTransport struct {
	inner http.RoundTripper
	calls *int
}

func (transport outageTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/oauth2/introspect") {
		*transport.calls++
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}, Request: request}, nil
	}
	return transport.inner.RoundTrip(request)
}

func TestInactiveTokenIsIntrospectedOnceWithinThirtySeconds(t *testing.T) {
	clock := newManualClock()
	w := newWorld(t, isis.WithClock(clock.Now))
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	calls := 0
	resource := introspectingResource(t, w, func(string) map[string]any {
		calls++
		return map[string]any{"active": false}
	})
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := resource.Verify(bearerRequest(token)); err == nil {
			t.Fatal("inactive token accepted")
		}
	}
	if calls != 1 {
		t.Fatalf("inactive token introspected %d times within the window, want 1", calls)
	}
	clock.Advance(31 * time.Second)
	if _, err := resource.Verify(bearerRequest(token)); err == nil {
		t.Fatal("inactive token accepted after the window")
	}
	if calls != 2 {
		t.Fatalf("inactive token introspected %d times after the window, want 2", calls)
	}
}

func TestActiveTokenIsIntrospectedEveryTime(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	calls := 0
	resource := introspectingResource(t, w, func(string) map[string]any {
		calls++
		return map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "client_id": "mobile", "scope": "read", "subject_type": "user"}
	})
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := resource.Verify(bearerRequest(token)); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 3 {
		t.Fatalf("active token introspected %d times, want 3", calls)
	}
}

func TestIntrospectionErrorIsNotCached(t *testing.T) {
	calls := 0
	fake := isistest.NewServer(t)
	issuer, err := isis.Discover(context.Background(), fake.URL(), isis.WithAllowInsecureRequests(),
		isis.WithHTTPClient(&http.Client{Transport: outageTransport{inner: fake.HTTPClient().Transport, calls: &calls}}))
	if err != nil {
		t.Fatal(err)
	}
	w := world{fake: fake, issuer: issuer}
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	resource := introspectingResource(t, w, func(string) map[string]any { return map[string]any{"active": false} })
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := resource.Verify(bearerRequest(token)); err == nil {
			t.Fatal("token accepted during an outage")
		}
	}
	if calls != 2 {
		t.Fatalf("outage introspected %d times, want 2", calls)
	}
}
