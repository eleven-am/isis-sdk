package isistest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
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

func (server *Server) RotateKey() {
	private := server.generateKey()
	server.mu.Lock()
	defer server.mu.Unlock()
	server.keys = []*signingKey{{private: private, algorithm: server.algorithm, id: "isis-" + randomUUID()}}
}

func (server *Server) generateKey() crypto.Signer {
	var (
		private crypto.Signer
		err     error
	)
	switch server.algorithm {
	case jose.RS256:
		private, err = rsa.GenerateKey(rand.Reader, signingKeyBits)
	case jose.ES256:
		private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.EdDSA:
		_, private, err = ed25519.GenerateKey(rand.Reader)
	default:
		server.t.Fatalf("isistest: unsupported signing algorithm %q", server.algorithm)
	}
	if err != nil {
		server.t.Fatal(err)
	}
	return private
}

func (server *Server) JWKSFetches() int {
	return int(server.jwks.Load())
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

func (server *Server) discovery(response http.ResponseWriter, _ *http.Request) {
	issuer := server.URL()
	base := strings.TrimSuffix(issuer, "/")
	document := map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         base + "/oauth2/authorize",
		"token_endpoint":                                 base + "/oauth2/token",
		"introspection_endpoint":                         base + "/oauth2/introspect",
		"end_session_endpoint":                           base + "/oauth2/logout",
		"jwks_uri":                                       base + "/.well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{string(server.algorithm)},
		"authorization_response_iss_parameter_supported": !server.omitIssuer(),
	}
	if server.omitTokenEndpoint {
		delete(document, "token_endpoint")
	}
	if server.omitEndSession {
		delete(document, "end_session_endpoint")
	}
	writeJSON(response, http.StatusOK, document)
}

func (server *Server) omitIssuer() bool {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.omitISS
}

func (server *Server) keySet(response http.ResponseWriter, _ *http.Request) {
	server.jwks.Add(1)
	server.mu.Lock()
	set := jose.JSONWebKeySet{}
	for _, key := range server.keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: key.private.Public(), KeyID: key.id, Algorithm: string(key.algorithm), Use: "sig"})
	}
	server.mu.Unlock()
	writeJSON(response, http.StatusOK, set)
}

func (server *Server) authenticate(request *http.Request, record *TokenRequest) (Client, string) {
	clientID, secret, basic := request.BasicAuth()
	if basic {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID = request.PostForm.Get("client_id")
	}
	server.mu.Lock()
	client, registered := server.clients[clientID]
	server.mu.Unlock()
	if !registered {
		return Client{}, "unknown client"
	}
	if client.Public {
		if basic || request.PostForm.Get("client_assertion") != "" {
			return Client{}, "a public client must not authenticate"
		}
		return client, ""
	}
	if basic {
		if secret != client.Secret || secret == "" {
			return Client{}, "wrong secret"
		}
		return client, ""
	}
	return client, server.checkAssertion(client, request.PostForm, record)
}

func (server *Server) checkAssertion(client Client, form url.Values, record *TokenRequest) string {
	assertion := form.Get("client_assertion")
	if assertion == "" || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || client.PublicKey == nil {
		return "no client authentication"
	}
	parsed, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return "unreadable client assertion"
	}
	var claims jwt.Claims
	if err := parsed.Claims(client.PublicKey, &claims); err != nil {
		return "client assertion signature"
	}
	expected := jwt.Expected{Issuer: client.ID, Subject: client.ID, AnyAudience: jwt.Audience{server.URL()}, Time: server.now()}
	if err := claims.ValidateWithLeeway(expected, time.Second); err != nil || claims.ID == "" {
		return "client assertion claims"
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.seen[claims.ID] {
		return "client assertion replayed"
	}
	server.seen[claims.ID] = true
	record.AssertionID = claims.ID
	return ""
}

func (server *Server) tokenEndpoint(response http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		writeError(response, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	record := TokenRequest{Form: request.PostForm, Header: request.Header.Clone()}
	defer func() {
		server.mu.Lock()
		server.requests = append(server.requests, record)
		server.mu.Unlock()
	}()
	client, failure := server.authenticate(request, &record)
	if failure != "" {
		writeError(response, http.StatusUnauthorized, "invalid_client", failure)
		return
	}
	if client.Public && request.PostForm.Get("grant_type") == "client_credentials" {
		writeError(response, http.StatusBadRequest, "unauthorized_client", "client credentials need a confidential client")
		return
	}
	thumbprint, proven := server.checkProof(response, request, &record)
	if !proven {
		return
	}
	server.issue(response, request.PostForm, client, thumbprint)
}

func (server *Server) checkProof(response http.ResponseWriter, request *http.Request, record *TokenRequest) (string, bool) {
	header := request.Header.Get("DPoP")
	if header == "" {
		return "", true
	}
	proof, err := ParseDPoPProof(header)
	if err != nil || proof.Method != request.Method || proof.URL != server.http.URL+request.URL.Path {
		writeError(response, http.StatusBadRequest, "invalid_dpop_proof", "proof refused")
		return "", false
	}
	record.DPoP = &proof
	server.mu.Lock()
	required := server.nonce
	server.mu.Unlock()
	if required != "" && proof.Nonce != required {
		response.Header().Set("DPoP-Nonce", required)
		writeError(response, http.StatusBadRequest, "use_dpop_nonce", "a server-provided nonce is required")
		return "", false
	}
	return proof.Thumbprint, true
}

func (server *Server) issue(response http.ResponseWriter, form url.Values, client Client, thumbprint string) {
	switch form.Get("grant_type") {
	case "authorization_code":
		server.issueForCode(response, form, client)
	case "refresh_token":
		server.issueForRefresh(response, form, client)
	case "client_credentials":
		server.respond(response, tokenGrant{access: server.serviceToken(form, client, "", thumbprint), scope: form.Get("scope"), thumbprint: thumbprint})
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		server.respond(response, tokenGrant{access: server.serviceToken(form, client, client.ID, thumbprint), scope: form.Get("scope"), thumbprint: thumbprint})
	default:
		writeError(response, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

func (server *Server) serviceToken(form url.Values, client Client, actor string, thumbprint string) string {
	claims := server.StandardClaims(form.Get("resource"), server.tokenLifetime())
	claims["sub"], claims["client_id"], claims["subject_type"] = strings.TrimPrefix(client.ID, servicePrefix), client.ID, "service"
	claims["scope"], claims["groups"] = form.Get("scope"), []string{}
	if actor != "" {
		claims["sub"], claims["subject_type"] = "subject-of-"+form.Get("subject_token"), "user"
		claims["act"] = map[string]any{"sub": actor}
	}
	if thumbprint != "" {
		claims["cnf"] = map[string]any{"jkt": thumbprint}
	}
	return server.Sign(TypeAccessToken, claims)
}

func (server *Server) issueForCode(response http.ResponseWriter, form url.Values, client Client) {
	server.mu.Lock()
	granted, found := server.codes[form.Get("code")]
	delete(server.codes, form.Get("code"))
	server.mu.Unlock()
	digest := sha256.Sum256([]byte(form.Get("code_verifier")))
	if !found || granted.client.ID != client.ID || granted.redirect != form.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(digest[:]) != granted.challenge {
		writeError(response, http.StatusBadRequest, "invalid_grant", "code refused")
		return
	}
	access := "access-" + randomID()
	server.respond(response, tokenGrant{access: access, refresh: server.rememberRefresh(granted), idToken: server.idToken(granted, access), scope: granted.scope})
}

func (server *Server) issueForRefresh(response http.ResponseWriter, form url.Values, client Client) {
	server.mu.Lock()
	granted, found := server.refresh[form.Get("refresh_token")]
	delete(server.refresh, form.Get("refresh_token"))
	server.mu.Unlock()
	if !found || granted.client.ID != client.ID {
		writeError(response, http.StatusBadRequest, "invalid_grant", "refresh token refused")
		return
	}
	server.respond(response, tokenGrant{access: "access-" + randomID(), refresh: server.rememberRefresh(granted), scope: granted.scope})
}

func (server *Server) rememberRefresh(granted authorization) string {
	token := "refresh-" + randomID()
	server.mu.Lock()
	server.refresh[token] = granted
	server.mu.Unlock()
	return token
}

func (server *Server) tokenLifetime() time.Duration {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.lifetime
}

func (server *Server) idToken(granted authorization, accessToken string) string {
	claims := server.StandardClaims(granted.client.ID, time.Hour)
	login := granted.login
	claims["sub"], claims["nonce"] = login.Subject, granted.nonce
	switch {
	case server.nullSessionID:
		claims["sid"] = nil
	case !server.omitSessionID:
		claims["sid"] = login.SessionID
	}
	scopes := strings.Fields(granted.scope)
	if slices.Contains(scopes, "profile") {
		setUnlessEmpty(claims, "name", login.Name)
		setUnlessEmpty(claims, "given_name", login.GivenName)
		setUnlessEmpty(claims, "family_name", login.FamilyName)
	}
	if slices.Contains(scopes, "email") && login.Email != "" {
		claims["email"], claims["email_verified"] = login.Email, login.EmailVerified
	}
	if slices.Contains(scopes, "groups") {
		claims["groups"] = nonNil(login.Groups)
	}
	claims["at_hash"] = accessTokenHash(server.algorithm, accessToken)
	return server.Sign("JWT", claims)
}

func accessTokenHash(algorithm jose.SignatureAlgorithm, accessToken string) string {
	var digest []byte
	switch algorithm {
	case jose.EdDSA:
		sum := sha512.Sum512([]byte(accessToken))
		digest = sum[:]
	default:
		sum := sha256.Sum256([]byte(accessToken))
		digest = sum[:]
	}
	return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

type tokenGrant struct {
	access     string
	refresh    string
	idToken    string
	scope      string
	thumbprint string
}

func (server *Server) respond(response http.ResponseWriter, grant tokenGrant) {
	tokenType := "Bearer"
	if grant.thumbprint != "" {
		tokenType = "DPoP"
	}
	body := map[string]any{"access_token": grant.access, "token_type": tokenType, "expires_in": int(server.tokenLifetime().Seconds())}
	for name, value := range map[string]string{"refresh_token": grant.refresh, "id_token": grant.idToken, "scope": grant.scope} {
		if value != "" {
			body[name] = value
		}
	}
	writeJSON(response, http.StatusOK, body)
}

func (server *Server) introspectionEndpoint(response http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		writeError(response, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	record := TokenRequest{Form: request.PostForm, Header: request.Header.Clone()}
	client, failure := server.authenticate(request, &record)
	if failure == "" && client.Public {
		failure = "introspection needs a confidential client"
	}
	if failure != "" {
		writeError(response, http.StatusUnauthorized, "invalid_client", failure)
		return
	}
	server.mu.Lock()
	inspect := server.inspect
	server.requests = append(server.requests, record)
	server.mu.Unlock()
	writeJSON(response, http.StatusOK, inspect(request.PostForm.Get("token")))
}

func writeJSON(response http.ResponseWriter, status int, body any) {
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(body)
}

func writeError(response http.ResponseWriter, status int, code string, description string) {
	writeJSON(response, status, map[string]string{"error": code, "error_description": description})
}

func randomUUID() string {
	var identifier [16]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		panic(err)
	}
	identifier[6] = identifier[6]&0x0f | 0x40
	identifier[8] = identifier[8]&0x3f | 0x80
	encoded := hex.EncodeToString(identifier[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func randomID() string {
	buffer := make([]byte, 12)
	if _, err := rand.Read(buffer); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buffer)
}

func (server *Server) Close() {
	server.http.Close()
}
