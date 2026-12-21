//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
)

type tlsTerminatingProxy struct {
	publicHost string
	backend    *url.URL
	envoy      http.RoundTripper
	forwarded  http.Header
}

func (proxy *tlsTerminatingProxy) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != proxy.publicHost {
		return proxy.envoy.RoundTrip(request)
	}
	proxy.forwarded = request.Header.Clone()
	forwarded := request.Clone(request.Context())
	forwarded.Host = request.URL.Host
	forwarded.URL.Scheme, forwarded.URL.Host = proxy.backend.Scheme, proxy.backend.Host
	return http.DefaultTransport.RoundTrip(forwarded)
}

func (world *stack) issuerBehindProxy(t *testing.T, backend *url.URL) (*isis.Issuer, *tlsTerminatingProxy) {
	t.Helper()
	envoy, err := url.Parse(world.Origins.Envoy)
	if err != nil {
		t.Fatal(err)
	}
	public, err := url.Parse(world.Resources.Vault.URI)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &tlsTerminatingProxy{publicHost: public.Host, backend: backend, envoy: envoyTransport{envoy: envoy, base: http.DefaultTransport}}
	issuer, err := isis.Discover(t.Context(), world.Origins.Issuer, isis.WithHTTPClient(&http.Client{Timeout: 20 * time.Second, Transport: proxy}), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	return issuer, proxy
}

func replay(t *testing.T, target string, headers http.Header, scheme string) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header = headers.Clone()
	if scheme != "" {
		_, token, _ := strings.Cut(request.Header.Get("Authorization"), " ")
		request.Header.Set("Authorization", scheme+" "+token)
	}
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestDPoPBoundTokenIsVerifiedByAResourceBehindATLSTerminatingProxy(t *testing.T) {
	for _, introspect := range []bool{false, true} {
		name := "local"
		if introspect {
			name = "introspection"
		}
		t.Run(name, func(t *testing.T) {
			world := requireStack(t)
			callers := make(chan isis.Caller, 4)
			backend := httptest.NewUnstartedServer(nil)
			issuer, proxy := world.issuerBehindProxy(t, &url.URL{Scheme: "http", Host: backend.Listener.Addr().String()})
			resource := world.resourceFor(t, issuer, introspect)
			backend.Config.Handler = resource.Middleware(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				caller, _ := isis.CallerFrom(request.Context())
				callers <- caller
				response.WriteHeader(http.StatusOK)
			}), isis.RequireScope(world.Scope("things.read")))
			backend.Start()
			t.Cleanup(backend.Close)

			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			service := world.serviceWith(t, issuer, isis.ClientSecret(world.Services.Secret.ClientSecret), world.Services.Secret.ClientID, key)
			publicURL := world.Resources.Vault.URI + "/things"
			reply, err := service.Client(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Get(publicURL)
			if err != nil {
				t.Fatal(err)
			}
			requireStatus(t, reply, http.StatusOK)
			if caller := <-callers; caller.Kind != isis.SubjectService || caller.ClientID != world.Services.Secret.ClientID {
				t.Fatalf("unexpected caller %+v", caller)
			}

			local := backend.URL + "/api/things"
			replayed := replay(t, local, proxy.forwarded, "")
			challenge := replayed.Header.Get("WWW-Authenticate")
			requireStatus(t, replayed, http.StatusUnauthorized)
			if !strings.Contains(challenge, "invalid_dpop_proof") {
				t.Fatalf("replayed proof: challenge %q", challenge)
			}
			bearer := replay(t, local, proxy.forwarded, "Bearer")
			challenge = bearer.Header.Get("WWW-Authenticate")
			requireStatus(t, bearer, http.StatusUnauthorized)
			if !strings.Contains(challenge, "invalid_token") {
				t.Fatalf("bearer: challenge %q", challenge)
			}
		})
	}
}
