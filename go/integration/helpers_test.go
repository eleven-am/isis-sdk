//go:build integration

package integration

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

type envoyTransport struct {
	envoy *url.URL
	base  http.RoundTripper
}

func (transport envoyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(request.URL.Hostname(), ".sdk.test") {
		return transport.base.RoundTrip(request)
	}
	forwarded := request.Clone(request.Context())
	forwarded.Host = request.URL.Host
	forwarded.URL.Scheme, forwarded.URL.Host = transport.envoy.Scheme, transport.envoy.Host
	return transport.base.RoundTrip(forwarded)
}

func (world *stack) issuerFor(t *testing.T, options ...isis.Option) *isis.Issuer {
	t.Helper()
	envoy, err := url.Parse(world.Origins.Envoy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: envoyTransport{envoy: envoy, base: http.DefaultTransport}}
	issuer, err := isis.Discover(t.Context(), world.Origins.Issuer, append([]isis.Option{isis.WithHTTPClient(client), isis.WithAllowInsecureRequests()}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func listen(t *testing.T, address string, handler http.Handler) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
}

func requireStatus(t *testing.T, reply *http.Response, want int) {
	t.Helper()
	body, _ := io.ReadAll(io.LimitReader(reply.Body, 4096))
	reply.Body.Close()
	if reply.StatusCode != want {
		t.Fatalf("status %d, want %d, body %q", reply.StatusCode, want, body)
	}
}

type observed struct {
	caller isis.Caller
	found  bool
	path   string
}

func (world *stack) upstream(t *testing.T, issuer *isis.Issuer, seen chan<- observed) {
	t.Helper()
	gates := map[string]*isis.Gate{}
	for _, host := range []string{world.Applications.Plain.Host, world.Applications.Vault.Host} {
		gate, err := issuer.Gate("https://" + host)
		if err != nil {
			t.Fatal(err)
		}
		gates[host] = gate
	}
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		gate, known := gates[request.Host]
		if !known {
			http.Error(response, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		gate.Middleware(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			caller, found := isis.CallerFrom(request.Context())
			seen <- observed{caller: caller, found: found, path: request.URL.Path}
			response.WriteHeader(http.StatusOK)
		})).ServeHTTP(response, request)
	})
	listen(t, itstack.UpstreamAddress, handler)
}

func awaitObserved(t *testing.T, seen <-chan observed) observed {
	t.Helper()
	select {
	case caller := <-seen:
		return caller
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream saw no request")
		return observed{}
	}
}

func asOAuth(err error, target **isis.OAuthError) bool {
	return errors.As(err, target)
}
