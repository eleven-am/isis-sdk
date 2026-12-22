package isis_test

import (
	"encoding/json"
	"errors"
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

const resourceURI = "https://api.example.com/v1"

func newServiceWorld(t *testing.T, auth isis.ClientAuth, registration isistest.Client) (world, *isis.ServiceClient) {
	t.Helper()
	w := newWorld(t)
	w.fake.RegisterClient(registration)
	config := isis.ServiceConfig{ClientID: registration.ID, Auth: auth}
	service, err := w.issuer.Service(config)
	if err != nil {
		t.Fatal(err)
	}
	return w, service
}

func TestTokenSourceFetchesOnceUnderConcurrency(t *testing.T) {
	w, service := newServiceWorld(t, isis.ClientSecret("s3cret"), isistest.Client{ID: "svc", Secret: "s3cret"})
	source := service.TokenSource(t.Context(), resourceURI, "read")
	var group sync.WaitGroup
	for range 40 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := source.Token(); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if requests := len(w.fake.Requests()); requests != 1 {
		t.Fatalf("expected one token request, saw %d", requests)
	}
	form := w.fake.Requests()[0].Form
	if form.Get("grant_type") != "client_credentials" || form.Get("resource") != resourceURI || form.Get("scope") != "read" {
		t.Fatalf("unexpected request %v", form)
	}
}

func TestTokenSourceRenewsSixtySecondsBeforeExpiry(t *testing.T) {
	w, service := newServiceWorld(t, isis.ClientSecret("s3cret"), isistest.Client{ID: "svc", Secret: "s3cret"})
	source := service.TokenSource(t.Context(), resourceURI)
	w.fake.SetTokenLifetime(50 * time.Second)
	for range 3 {
		if _, err := source.Token(); err != nil {
			t.Fatal(err)
		}
	}
	if requests := len(w.fake.Requests()); requests != 3 {
		t.Fatalf("a token inside the renewal margin must be refetched; saw %d requests", requests)
	}
	w.fake.SetTokenLifetime(10 * time.Minute)
	before := len(w.fake.Requests())
	for range 3 {
		if _, err := source.Token(); err != nil {
			t.Fatal(err)
		}
	}
	if fetched := len(w.fake.Requests()) - before; fetched != 1 {
		t.Fatalf("a fresh token must be reused; saw %d fetches", fetched)
	}
}

func TestPrivateKeyAuthenticationUsesAFreshAssertionEveryRequest(t *testing.T) {
	key := ecKey(t)
	w, service := newServiceWorld(t, isis.PrivateKey(key, "k1"), isistest.Client{ID: "svc", PublicKey: &key.PublicKey})
	for range 3 {
		if _, err := service.Exchange(t.Context(), "subject-token", resourceURI, "read"); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for _, request := range w.fake.Requests() {
		if request.AssertionID == "" || seen[request.AssertionID] {
			t.Fatalf("assertion id missing or reused: %q", request.AssertionID)
		}
		seen[request.AssertionID] = true
	}
	if len(seen) != 3 {
		t.Fatalf("expected three requests, saw %d", len(seen))
	}
}

func TestExchangeSendsStandardParametersAndReturnsDelegatedToken(t *testing.T) {
	w, service := newServiceWorld(t, isis.ClientSecret("s3cret"), isistest.Client{ID: "svc", Secret: "s3cret"})
	token, err := service.Exchange(t.Context(), "user-access-token", resourceURI, "read", "write")
	if err != nil {
		t.Fatal(err)
	}
	form := w.fake.Requests()[0].Form
	for name, want := range map[string]string{
		"grant_type":         "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token":      "user-access-token",
		"subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
		"resource":           resourceURI,
		"scope":              "read write",
	} {
		if form.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, form.Get(name), want)
		}
	}
	if token.AccessToken == "" || token.Type() != "Bearer" {
		t.Fatalf("unexpected token %+v", token)
	}
}

func TestTokenEndpointFailuresBecomeOAuthErrors(t *testing.T) {
	_, service := newServiceWorld(t, isis.ClientSecret("wrong"), isistest.Client{ID: "svc", Secret: "s3cret"})
	_, err := service.TokenSource(t.Context(), resourceURI).Token()
	var failure *isis.OAuthError
	if !errors.As(err, &failure) || failure.Code != "invalid_client" || failure.Status != http.StatusUnauthorized {
		t.Fatalf("expected invalid_client, got %v", err)
	}
}

func dpopWorld(t *testing.T) (world, *isis.ServiceClient) {
	t.Helper()
	w := newWorld(t)
	w.fake.RegisterClient(isistest.Client{ID: "svc", Secret: "s3cret"})
	service, err := w.issuer.Service(isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret"), DPoPKey: ecKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return w, service
}

func TestTokenEndpointRetriesOnceWithTheDemandedDPoPNonce(t *testing.T) {
	w, service := dpopWorld(t)
	w.fake.RequireDPoPNonce("token-nonce")
	token, err := service.TokenSource(t.Context(), resourceURI).Token()
	if err != nil {
		t.Fatal(err)
	}
	requests := w.fake.Requests()
	if len(requests) != 2 || requests[0].DPoP == nil || requests[0].DPoP.Nonce != "" || requests[1].DPoP.Nonce != "token-nonce" {
		t.Fatalf("expected a nonce-less attempt then a retry with the nonce, got %+v", requests)
	}
	if token.Type() != "DPoP" || requests[1].DPoP.Method != http.MethodPost {
		t.Fatalf("token should be DPoP-bound: %+v", token)
	}
}

func TestClientSendsDPoPProofBoundToTheTokenAndRetriesOnNonceDemand(t *testing.T) {
	w, service := dpopWorld(t)
	var mu sync.Mutex
	var proofs []isistest.DPoPProof
	var authorizations []string
	resource := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		proof, err := isistest.ProofOf(request)
		if err != nil {
			http.Error(response, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		proofs = append(proofs, proof)
		authorizations = append(authorizations, request.Header.Get("Authorization"))
		mu.Unlock()
		if proof.Nonce != "resource-nonce" {
			response.Header().Set("DPoP-Nonce", "resource-nonce")
			response.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256"`)
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		response.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(resource.Close)
	client := service.Client(t.Context(), resource.URL, "read")
	reply, err := client.Post(resource.URL+"/things?x=1", "text/plain", stringsReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent || len(proofs) != 2 {
		t.Fatalf("status %d after %d attempts", reply.StatusCode, len(proofs))
	}
	token := w.fake.Requests()[0]
	if token.DPoP == nil {
		t.Fatal("token request carried no proof")
	}
	for _, proof := range proofs {
		accessToken := authorizations[0][len("DPoP "):]
		if proof.AccessTokenHash != isistest.AccessTokenHash(accessToken) || proof.Method != http.MethodPost || proof.URL != resource.URL+"/things" || proof.Thumbprint != token.DPoP.Thumbprint {
			t.Fatalf("proof not bound to the request and token: %+v", proof)
		}
	}
	if proofs[0].ID == proofs[1].ID {
		t.Fatal("the retry reused a proof")
	}
}

func TestClientDoesNotRetryNonRewindableBodies(t *testing.T) {
	_, service := dpopWorld(t)
	attempts := 0
	resource := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		attempts++
		response.Header().Set("DPoP-Nonce", "n")
		response.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		response.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(resource.Close)
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, resource.URL, opaqueReader{})
	reply, err := service.Client(t.Context(), resource.URL).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if attempts != 1 {
		t.Fatalf("a body that cannot be replayed was sent %d times", attempts)
	}
}

func TestClientReturnsRedirectsWithoutForwardingCredentials(t *testing.T) {
	bearer := func(t *testing.T) *isis.ServiceClient {
		_, service := newServiceWorld(t, isis.ClientSecret("s3cret"), isistest.Client{ID: "svc", Secret: "s3cret"})
		return service
	}
	dpop := func(t *testing.T) *isis.ServiceClient {
		_, service := dpopWorld(t)
		return service
	}
	for name, newService := range map[string]func(*testing.T) *isis.ServiceClient{"bearer": bearer, "dpop": dpop} {
		t.Run(name, func(t *testing.T) {
			service := newService(t)
			var foreignRequests int
			foreign := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				foreignRequests++
			}))
			t.Cleanup(foreign.Close)
			api := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				http.Redirect(response, request, foreign.URL+"/stolen", http.StatusFound)
			}))
			t.Cleanup(api.Close)
			reply, err := service.Client(t.Context(), api.URL, "read").Get(api.URL)
			if err != nil {
				t.Fatal(err)
			}
			reply.Body.Close()
			if reply.StatusCode != http.StatusFound || foreignRequests != 0 {
				t.Fatalf("status %d, %d requests reached the redirect target", reply.StatusCode, foreignRequests)
			}
		})
	}
}

func TestTokenEndpointDoesNotFollowRedirects(t *testing.T) {
	sink, requests := countingSink(t)
	redirector := redirectingTo(t, http.StatusTemporaryRedirect, sink.URL)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{Issuer: redirector.URL, JWKSURI: redirector.URL + "/jwks", TokenEndpoint: redirector.URL + "/token"}, isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.Service(isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.TokenSource(t.Context(), resourceURI).Token()
	var failure *isis.OAuthError
	if !errors.As(err, &failure) || failure.Code != "invalid_response" {
		t.Fatalf("expected invalid_response, got %v", err)
	}
	if seen := requests.Load(); seen != 0 {
		t.Fatalf("%d requests reached the redirect target", seen)
	}
}

func TestPublicClientsAreRefusedForClientCredentialsAndIntrospection(t *testing.T) {
	w := newWorld(t)
	if _, err := w.issuer.Service(isis.ServiceConfig{ClientID: "cli", Auth: isis.PublicClient()}); err == nil {
		t.Error("a public client was accepted as a service client")
	}
	if _, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI, Introspection: &isis.Introspection{ClientID: "cli", Auth: isis.PublicClient()}}); err == nil {
		t.Error("a public client was accepted for introspection")
	}
}

type recordingTransport struct {
	mu        sync.Mutex
	requests  []string
	expiresIn int
}

func (transport *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.requests = append(transport.requests, request.URL.String())
	body := `{}`
	if strings.HasSuffix(request.URL.Path, "/token") {
		grant := map[string]any{"access_token": "access", "token_type": "Bearer"}
		if transport.expiresIn > 0 {
			grant["expires_in"] = transport.expiresIn
		}
		encoded, _ := json.Marshal(grant)
		body = string(encoded)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

func (transport *recordingTransport) seen() []string {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]string(nil), transport.requests...)
}

func recordedService(t *testing.T, transport *recordingTransport, options ...isis.Option) *isis.ServiceClient {
	t.Helper()
	options = append([]isis.Option{isis.WithHTTPClient(&http.Client{Transport: transport})}, options...)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks", TokenEndpoint: "https://auth.example.test/token"}, options...)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.Service(isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestClientSendsItsTokenOnlyToTheResourceOrigin(t *testing.T) {
	cases := map[string]struct {
		resource, target string
		allowed          bool
	}{
		"same origin":         {"https://api.example.com/v1", "https://api.example.com/other", true},
		"default port":        {"https://api.example.com/v1", "HTTPS://API.Example.com:443/v1", true},
		"another host":        {"https://api.example.com/v1", "https://evil.example.com/v1", false},
		"another port":        {"https://api.example.com/v1", "https://api.example.com:8443/v1", false},
		"downgraded to http":  {"https://api.example.com/v1", "http://api.example.com/v1", false},
		"http resource":       {"http://api.example.com/v1", "http://api.example.com/v1", false},
		"unreadable resource": {"api", "https://api.example.com/v1", false},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			transport := &recordingTransport{expiresIn: 3600}
			reply, err := recordedService(t, transport).Client(t.Context(), entry.resource).Get(entry.target)
			if entry.allowed {
				if err != nil {
					t.Fatal(err)
				}
				reply.Body.Close()
				return
			}
			if !errors.Is(err, isis.ErrTargetOutsideResource) {
				t.Fatalf("expected ErrTargetOutsideResource, got %v", err)
			}
			if sent := transport.seen(); len(sent) != 0 {
				t.Fatalf("requests were sent: %q", sent)
			}
		})
	}
}

func TestTokensWithoutExpiresInAreNotReused(t *testing.T) {
	transport := &recordingTransport{}
	source := recordedService(t, transport).TokenSource(t.Context(), resourceURI)
	for range 2 {
		if _, err := source.Token(); err != nil {
			t.Fatal(err)
		}
	}
	if fetched := len(transport.seen()); fetched != 2 {
		t.Fatalf("expected two token requests, saw %d", fetched)
	}
}

func TestTokenSourceRenewsOnTheIssuerClock(t *testing.T) {
	clock := newManualClock()
	transport := &recordingTransport{expiresIn: 3600}
	source := recordedService(t, transport, isis.WithClock(clock.Now)).TokenSource(t.Context(), resourceURI)
	fetch := func(want int) {
		t.Helper()
		if _, err := source.Token(); err != nil {
			t.Fatal(err)
		}
		if got := len(transport.seen()); got != want {
			t.Fatalf("expected %d token requests, saw %d", want, got)
		}
	}
	fetch(1)
	fetch(1)
	clock.Advance(3600*time.Second - 59*time.Second)
	fetch(2)
}
