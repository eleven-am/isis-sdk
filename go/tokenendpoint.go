package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const responseLimit = 1 << 20

type endpoint struct {
	issuer            *Issuer
	url               string
	clientID          string
	auth              ClientAuth
	postSecret        bool
	assertionAudience string
	dpop              *dpopProver
}

type endpointResponse struct {
	status int
	header http.Header
	body   []byte
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
}

type errorResponse struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (issuer *Issuer) tokenEndpoint(clientID string, auth ClientAuth, dpop *dpopProver) (*endpoint, error) {
	if issuer.metadata.TokenEndpoint == "" {
		return nil, errors.New("isis: the issuer metadata has no token_endpoint")
	}
	return &endpoint{
		issuer:            issuer,
		url:               issuer.metadata.TokenEndpoint,
		clientID:          clientID,
		auth:              auth,
		postSecret:        issuer.profile.postsClientSecret(issuer.metadata.TokenEndpointAuthMethods),
		dpop:              dpop,
		assertionAudience: issuer.profile.assertionAudience(issuer.url, issuer.metadata.TokenEndpoint),
	}, nil
}

func (target *endpoint) token(ctx context.Context, form url.Values) (*oauth2.Token, error) {
	response, err := target.post(ctx, form)
	if err != nil {
		return nil, err
	}
	if response.status != http.StatusOK {
		return nil, response.failure()
	}
	var decoded tokenResponse
	err = json.Unmarshal(response.body, &decoded)
	tokenType, usable := usableTokenType(decoded.TokenType)
	if err != nil || decoded.AccessToken == "" || !usable {
		return nil, &OAuthError{Code: "invalid_response", Description: "the token response is not valid", Status: response.status}
	}
	token := &oauth2.Token{AccessToken: decoded.AccessToken, TokenType: tokenType, RefreshToken: decoded.RefreshToken}
	if decoded.ExpiresIn > 0 {
		token.Expiry = target.issuer.now().Add(time.Duration(decoded.ExpiresIn) * time.Second)
	}
	return token.WithExtra(map[string]any{"id_token": decoded.IDToken, "scope": decoded.Scope}), nil
}

func usableTokenType(declared string) (string, bool) {
	for _, scheme := range []string{schemeBearer, schemeDPoP} {
		if strings.EqualFold(declared, scheme) {
			return scheme, true
		}
	}
	return "", false
}

func (target *endpoint) post(ctx context.Context, form url.Values) (endpointResponse, error) {
	return target.postWithProof(ctx, form, nil)
}

func (target *endpoint) postBound(ctx context.Context, form url.Values, accessToken string) (endpointResponse, error) {
	if accessToken == "" || target.dpop == nil {
		return endpointResponse{}, ErrNoCredential
	}
	return target.postWithProof(ctx, form, &accessToken)
}

func (target *endpoint) postWithProof(ctx context.Context, form url.Values, accessToken *string) (endpointResponse, error) {
	response, err := target.attempt(ctx, form, accessToken)
	if err != nil || target.dpop == nil || !response.demandsNonce() {
		return response, err
	}
	return target.attempt(ctx, form, accessToken)
}

func (target *endpoint) attempt(ctx context.Context, form url.Values, accessToken *string) (endpointResponse, error) {
	location, err := url.Parse(target.url)
	if err != nil {
		return endpointResponse{}, err
	}
	signed := cloneForm(form)
	signed.Set("client_id", target.clientID)
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}}
	authentication := &clientRequest{clientID: target.clientID, audience: target.assertionAudience, now: target.issuer.now(), postSecret: target.postSecret, form: signed, header: header}
	if err := target.auth.apply(authentication); err != nil {
		return endpointResponse{}, err
	}
	if target.dpop != nil {
		token := ""
		if accessToken != nil {
			token = *accessToken
		}
		proof, err := target.dpop.proof(http.MethodPost, location, token, target.issuer.now())
		if err != nil {
			return endpointResponse{}, err
		}
		header.Set(headerDPoP, proof)
	}
	if accessToken != nil {
		header.Set("Authorization", schemeDPoP+" "+*accessToken)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.url, strings.NewReader(signed.Encode()))
	if err != nil {
		return endpointResponse{}, err
	}
	request.Header = header
	reply, err := target.issuer.client.Do(request)
	if err != nil {
		return endpointResponse{}, err
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, responseLimit))
	if err != nil {
		return endpointResponse{}, err
	}
	if target.dpop != nil {
		target.dpop.remember(location, reply.Header.Get(headerDPoPNonce))
	}
	return endpointResponse{status: reply.StatusCode, header: reply.Header, body: body}, nil
}

func cloneForm(form url.Values) url.Values {
	clone := make(url.Values, len(form)+3)
	for name, values := range form {
		clone[name] = append([]string(nil), values...)
	}
	return clone
}

func (response endpointResponse) demandsNonce() bool {
	return response.status >= http.StatusBadRequest && response.header.Get(headerDPoPNonce) != "" && response.nonceCode() == codeUseDPoPNonce
}

func (response endpointResponse) nonceCode() string {
	if challenge := ParseChallenge(response.header); challenge != nil && challenge.Code == codeUseDPoPNonce {
		return challenge.Code
	}
	return response.failure().Code
}

func (response endpointResponse) failure() *OAuthError {
	var decoded errorResponse
	failure := &OAuthError{Status: response.status}
	if err := json.Unmarshal(response.body, &decoded); err != nil || decoded.Code == "" {
		failure.Code = "invalid_response"
		failure.Description = fmt.Sprintf("unexpected status %d without an OAuth error body", response.status)
		return failure
	}
	failure.Code, failure.Description = decoded.Code, decoded.Description
	if challenge := ParseChallenge(response.header); challenge != nil {
		failure.MaxAge, failure.ACRValues = challenge.MaxAge, challenge.ACRValues
	}
	return failure
}

func idTokenOf(token *oauth2.Token) string {
	text, _ := token.Extra("id_token").(string)
	return text
}

func scopesOf(token *oauth2.Token) []string {
	text, _ := token.Extra("scope").(string)
	return strings.Fields(text)
}

var errRefreshArguments = errors.New("isis: a refresh token and the expected subject are required")
