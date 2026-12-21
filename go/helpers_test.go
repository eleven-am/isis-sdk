package isis_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

type world struct {
	fake   *isistest.Server
	issuer *isis.Issuer
}

func newWorld(t *testing.T, options ...isis.Option) world {
	t.Helper()
	fake := isistest.NewServer(t)
	options = append([]isis.Option{isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests()}, options...)
	issuer, err := isis.Discover(context.Background(), fake.URL(), options...)
	if err != nil {
		t.Fatal(err)
	}
	return world{fake: fake, issuer: issuer}
}

func gateOf(t *testing.T, issuer *isis.Issuer, audience string) *isis.Gate {
	t.Helper()
	gate, err := issuer.Gate(audience)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serve(handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func passthrough(called *bool) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		*called = true
		response.WriteHeader(http.StatusNoContent)
	})
}

func userCaller() isis.Caller {
	return isis.Caller{
		Subject:    "user-1",
		Kind:       isis.SubjectUser,
		Credential: isis.CredentialSession,
		ClientID:   "web",
		Scopes:     []string{"read", "write"},
		Groups:     []string{"staff"},
		Person:     &isis.Person{Email: "ada@example.com", EmailVerified: true, Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace", Picture: "https://issuer.example/pictures/1"},
	}
}

func jsonOf(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func stringsReader(text string) *strings.Reader {
	return strings.NewReader(text)
}

type opaqueReader struct{}

func (opaqueReader) Read([]byte) (int, error) {
	return 0, io.EOF
}

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func newManualClock() *manualClock {
	return &manualClock{now: time.Now()}
}

func (clock *manualClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *manualClock) Advance(elapsed time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(elapsed)
}
