package isis_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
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
	gate := gateOf(t, w.issuer, origin)
	skewed := func(age time.Duration) error {
		claims := w.fake.StandardClaims(origin, -age)
		claims["htm"], claims["htu"] = "GET", origin+"/"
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
	if _, err := gateOf(t, w.issuer, origin).Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err == nil {
		t.Fatal("the issuer clock was ignored")
	}
}

func TestGateToleratesATrailingSlashOnThePublicOrigin(t *testing.T) {
	w := newWorld(t)
	if _, err := gateOf(t, w.issuer, origin+"/").Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatal(err)
	}
}

func TestNewIssuerNeedsNoNetworkAndVerifiesWithTheGivenEndpoints(t *testing.T) {
	fake := isistest.NewServer(t)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{
		Issuer:        fake.URL(),
		JWKSURI:       fake.URL() + "/.well-known/jwks.json",
		TokenEndpoint: fake.URL() + "/oauth2/token",
	}, isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	if fetched := fake.JWKSFetches(); fetched != 0 || len(fake.Requests()) != 0 {
		t.Fatalf("constructing an issuer touched the network: %d key set fetches", fetched)
	}
	resource, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI})
	if err != nil {
		t.Fatal(err)
	}
	token := fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatal(err)
	}
}

func TestNewIssuerRefusesMetadataWithoutItsRequiredEndpoints(t *testing.T) {
	complete := isis.IssuerMetadata{Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks", TokenEndpoint: "https://auth.example.test/token"}
	for name, change := range map[string]func(*isis.IssuerMetadata){
		"issuer":   func(metadata *isis.IssuerMetadata) { metadata.Issuer = "" },
		"jwks uri": func(metadata *isis.IssuerMetadata) { metadata.JWKSURI = "" },
	} {
		t.Run(name, func(t *testing.T) {
			metadata := complete
			change(&metadata)
			if _, err := isis.NewIssuer(metadata); err == nil {
				t.Fatalf("metadata without %s was accepted", name)
			}
		})
	}
	if _, err := isis.NewIssuer(complete); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverKeepsATrailingSlashPathIssuer(t *testing.T) {
	fake := isistest.NewServer(t, isistest.WithIssuerPath("/application/o/app/"))
	issuer, err := isis.Discover(t.Context(), fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatalf("a path issuer with a trailing slash failed discovery: %v", err)
	}
	if issuer.URL() != fake.URL() || !strings.HasSuffix(issuer.URL(), "/") {
		t.Fatalf("issuer %q, want %q", issuer.URL(), fake.URL())
	}
	w := appWorld{world: world{fake: fake, issuer: issuer}}
	fake.RegisterClient(isistest.Client{ID: "web", Secret: "s3cret", RedirectURI: redirectURL})
	if w.app, err = issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, StateKey: [32]byte{1}}); err != nil {
		t.Fatal(err)
	}
	location, cookie := w.startSignIn(t, isis.SignIn{})
	if _, err := w.complete(t, fake.Authorize(location, ada), cookie); err != nil {
		t.Fatalf("sign-in against a path issuer failed: %v", err)
	}
}

func TestDiscoverComparesTheIssuerExactly(t *testing.T) {
	cases := map[string]struct{ configured, document string }{
		"document adds a slash":      {"", "/"},
		"configured adds a slash":    {"/", ""},
		"one character differs":      {"/app/", "/apq/"},
		"path slash missing in file": {"/app/", "/app"},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			var origin string
			stub := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(response).Encode(map[string]string{"issuer": origin + entry.document, "jwks_uri": origin + "/jwks", "token_endpoint": origin + "/token"})
			}))
			t.Cleanup(stub.Close)
			origin = stub.URL
			_, err := isis.Discover(t.Context(), origin+entry.configured, isis.WithAllowInsecureRequests())
			if !errors.Is(err, isis.ErrIssuerMismatch) {
				t.Fatalf("expected ErrIssuerMismatch, got %v", err)
			}
		})
	}
}

func TestDiscoverRefusesAnHTTPIssuerBeforeAnyRequest(t *testing.T) {
	var requests atomic.Int64
	stub := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(stub.Close)
	if _, err := isis.Discover(t.Context(), stub.URL); err == nil {
		t.Fatal("an http issuer was accepted")
	}
	if seen := requests.Load(); seen != 0 {
		t.Fatalf("%d requests reached an insecure issuer", seen)
	}
}

func redirectingTo(t *testing.T, status int, target string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		http.Redirect(response, request, target+request.URL.Path, status)
	}))
	t.Cleanup(server.Close)
	return server
}

func countingSink(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	requests := &atomic.Int64{}
	sink := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(response).Encode(map[string]any{})
	}))
	t.Cleanup(sink.Close)
	return sink, requests
}

func TestDiscoveryDoesNotFollowRedirects(t *testing.T) {
	sink, requests := countingSink(t)
	redirector := redirectingTo(t, http.StatusTemporaryRedirect, sink.URL)
	if _, err := isis.Discover(t.Context(), redirector.URL, isis.WithAllowInsecureRequests()); err == nil {
		t.Fatal("a redirected discovery succeeded")
	}
	if seen := requests.Load(); seen != 0 {
		t.Fatalf("%d requests reached the redirect target", seen)
	}
}

func TestKeySetFetchDoesNotFollowRedirects(t *testing.T) {
	fake := isistest.NewServer(t)
	redirector := redirectingTo(t, http.StatusTemporaryRedirect, fake.URL())
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{Issuer: fake.URL(), JWKSURI: redirector.URL + "/.well-known/jwks.json"}, isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	resource, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI})
	if err != nil {
		t.Fatal(err)
	}
	token := fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable, got %v", err)
	}
	if fetched := fake.JWKSFetches(); fetched != 0 {
		t.Fatalf("%d fetches reached the redirect target", fetched)
	}
}
func TestReadyFetchesTheKeysAndReportsFailures(t *testing.T) {
	w := newWorld(t)
	if fetched := w.fake.JWKSFetches(); fetched != 0 {
		t.Fatalf("discovery already fetched %d key sets", fetched)
	}
	for range 2 {
		if err := w.issuer.Ready(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if fetched := w.fake.JWKSFetches(); fetched != 1 {
		t.Fatalf("expected one key set fetch, saw %d", fetched)
	}
	broken := newWorld(t)
	broken.fake.Close()
	if err := broken.issuer.Ready(t.Context()); !errors.Is(err, isis.ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable, got %v", err)
	}
}
