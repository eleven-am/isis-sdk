// Package isistest provides a fake isis issuer for tests of code that uses the
// isis SDK. NewServer starts an in-process HTTP server serving discovery,
// token, introspection and JWKS endpoints; Authorize issues an authorization
// code for a login without an HTTP round trip. The Server mints ID tokens,
// access tokens, assertions and logout tokens for the callers a test
// describes, and SignDPoPProof and ParseDPoPProof build and inspect DPoP
// proofs for sender-constrained flows.
package isistest

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	signingKeyBits = 3072
	servicePrefix  = "svc_"

	AlgorithmRS256 = "RS256"
	AlgorithmES256 = "ES256"
	AlgorithmEdDSA = "EdDSA"
)

type Client struct {
	ID          string
	Secret      string
	PublicKey   crypto.PublicKey
	Public      bool
	RedirectURI string
}

type Login struct {
	Subject       string
	SessionID     string
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	Groups        []string
	Nonce         string
	AMR           []string
}

type TokenRequest struct {
	Form        url.Values
	Header      http.Header
	AssertionID string
	DPoP        *DPoPProof
}

type Option func(*Server)

func WithClock(clock func() time.Time) Option {
	return func(server *Server) { server.clock = clock }
}

func WithSigningAlgorithm(algorithm string) Option {
	return func(server *Server) { server.algorithm = jose.SignatureAlgorithm(algorithm) }
}

func WithIssuerPath(path string) Option {
	return func(server *Server) { server.issuerPath = path }
}

func WithoutSessionID() Option {
	return func(server *Server) { server.omitSessionID = true }
}

func WithNullSessionID() Option {
	return func(server *Server) { server.nullSessionID = true }
}

func OmitEndSession() Option {
	return func(server *Server) { server.omitEndSession = true }
}

func WithoutTokenEndpoint() Option {
	return func(server *Server) { server.omitTokenEndpoint = true }
}

type authorization struct {
	client    Client
	login     Login
	nonce     string
	challenge string
	redirect  string
	scope     string
}

type Server struct {
	t        testing.TB
	http     *httptest.Server
	clock    func() time.Time
	jwks     atomic.Int64
	mu       sync.Mutex
	keys     []*signingKey
	clients  map[string]Client
	codes    map[string]authorization
	refresh  map[string]authorization
	seen     map[string]bool
	requests []TokenRequest
	lifetime time.Duration
	nonce    string
	inspect  func(token string) map[string]any
	omitISS  bool

	algorithm         jose.SignatureAlgorithm
	issuerPath        string
	omitSessionID     bool
	nullSessionID     bool
	omitEndSession    bool
	omitTokenEndpoint bool
}

func NewServer(t testing.TB, options ...Option) *Server {
	t.Helper()
	server := &Server{
		t:         t,
		clock:     time.Now,
		clients:   map[string]Client{},
		codes:     map[string]authorization{},
		refresh:   map[string]authorization{},
		seen:      map[string]bool{},
		lifetime:  time.Hour,
		algorithm: jose.RS256,
		inspect:   func(string) map[string]any { return map[string]any{"active": false} },
	}
	for _, apply := range options {
		apply(server)
	}
	server.RotateKey()
	mux := http.NewServeMux()
	prefix := strings.TrimSuffix(server.issuerPath, "/")
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", server.discovery)
	mux.HandleFunc("GET "+prefix+"/.well-known/jwks.json", server.keySet)
	mux.HandleFunc("POST "+prefix+"/oauth2/token", server.tokenEndpoint)
	mux.HandleFunc("POST "+prefix+"/oauth2/introspect", server.introspectionEndpoint)
	server.http = httptest.NewServer(mux)
	t.Cleanup(server.http.Close)
	return server
}

func (server *Server) URL() string {
	return server.http.URL + server.issuerPath
}

func (server *Server) HTTPClient() *http.Client {
	return server.http.Client()
}

func (server *Server) now() time.Time {
	return server.clock()
}

func (server *Server) RegisterClient(client Client) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.clients[client.ID] = client
}

func (server *Server) SetTokenLifetime(lifetime time.Duration) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.lifetime = lifetime
}

func (server *Server) RequireDPoPNonce(nonce string) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.nonce = nonce
}

func (server *Server) OmitIssuerParameter() {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.omitISS = true
}

func (server *Server) SetIntrospection(inspect func(token string) map[string]any) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.inspect = inspect
}

func (server *Server) Requests() []TokenRequest {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]TokenRequest(nil), server.requests...)
}

func (server *Server) Authorize(location string, login Login) string {
	server.t.Helper()
	parsed, err := url.Parse(location)
	if err != nil {
		server.t.Fatal(err)
	}
	query := parsed.Query()
	server.mu.Lock()
	defer server.mu.Unlock()
	client, registered := server.clients[query.Get("client_id")]
	if !registered || client.RedirectURI != query.Get("redirect_uri") {
		server.t.Fatalf("authorization request for unregistered client or redirect: %s", location)
	}
	nonce := query.Get("nonce")
	if login.Nonce != "" {
		nonce = login.Nonce
	}
	code := randomID()
	server.codes[code] = authorization{client: client, login: login, nonce: nonce, challenge: query.Get("code_challenge"), redirect: client.RedirectURI, scope: query.Get("scope")}
	callback, _ := url.Parse(client.RedirectURI)
	response := callback.Query()
	response.Set("code", code)
	response.Set("state", query.Get("state"))
	if !server.omitISS {
		response.Set("iss", server.URL())
	}
	callback.RawQuery = response.Encode()
	return callback.String()
}

func (server *Server) Close() {
	server.http.Close()
}
