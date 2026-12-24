package isistest

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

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
