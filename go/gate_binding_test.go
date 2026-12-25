package isis_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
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

func TestGateAcceptsAnAssertionWithoutBinding(t *testing.T) {
	w := newWorld(t)
	if _, err := gateOf(t, w.issuer, origin).Verify(boundRequest(http.MethodPost, origin+"/anything", w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatal(err)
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
