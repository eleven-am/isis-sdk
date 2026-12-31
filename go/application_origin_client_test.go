package isis_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
)

func TestOriginLookupUsesIssuerTokenAndExactOrigin(t *testing.T) {
	const origin = "https://app.example.test:8443"
	var tokenCalls, lookups atomic.Int32
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"token_endpoint":%q,"id_token_signing_alg_values_supported":["RS256"]}`,
			server.URL, server.URL+"/jwks", server.URL+"/token")
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("resource") != server.URL+"/mcp" ||
			r.FormValue("scope") != "isis.application_origins:read" {
			t.Error("token request did not ask for the issuer's application origin scope")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"sample","token_type":"bearer","expires_in":300}`)
	})
	mux.HandleFunc("GET /api/application-origin", func(w http.ResponseWriter, r *http.Request) {
		lookup := lookups.Add(1)
		if got := r.URL.Query()["origin"]; len(got) != 1 || got[0] != origin {
			t.Errorf("origin = %q, want %q", got, origin)
		}
		if r.Header.Get("Authorization") != "Bearer sample" {
			t.Error("missing the service token")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"registered":%t}`, lookup == 1)
	})
	issuer, err := isis.Discover(t.Context(), server.URL, isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.Service(isis.ServiceConfig{ClientID: "svc-test", Auth: isis.ClientSecret("sample-secret")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{true, false} {
		got, err := service.IsRegisteredApplicationOrigin(t.Context(), origin)
		if got != want || err != nil {
			t.Fatalf("lookup = %t, %v, want %t", got, err, want)
		}
	}
	if tokenCalls.Load() != 1 || lookups.Load() != 2 {
		t.Fatalf("token calls = %d, lookups = %d, want 1 and 2", tokenCalls.Load(), lookups.Load())
	}
}
