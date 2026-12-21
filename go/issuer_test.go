package isis_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	gate := w.issuer.Gate(origin)
	skewed := func(age time.Duration) error {
		claims := w.fake.StandardClaims(origin, -age)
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
	if _, err := w.issuer.Gate(origin).Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err == nil {
		t.Fatal("the issuer clock was ignored")
	}
}

func TestGateToleratesATrailingSlashOnThePublicOrigin(t *testing.T) {
	w := newWorld(t)
	if _, err := w.issuer.Gate(origin + "/").Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatal(err)
	}
}

func TestNewIssuerNeedsNoNetworkAndVerifiesWithTheGivenEndpoints(t *testing.T) {
	fake := isistest.NewServer(t)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{
		Issuer:        fake.URL(),
		JWKSURI:       fake.URL() + "/.well-known/jwks.json",
		TokenEndpoint: fake.URL() + "/oauth2/token",
	}, isis.WithHTTPClient(fake.HTTPClient()))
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
		"issuer":         func(metadata *isis.IssuerMetadata) { metadata.Issuer = "" },
		"jwks uri":       func(metadata *isis.IssuerMetadata) { metadata.JWKSURI = "" },
		"token endpoint": func(metadata *isis.IssuerMetadata) { metadata.TokenEndpoint = "" },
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
