package isis

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	tokenRenewalMargin = 60 * time.Second

	grantClientCredentials = "client_credentials"
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
)

var errPublicClient = errors.New("isis: client credentials and introspection need a confidential client")

var reservedTokenParameters = []string{
	"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "scope", "resource",
	"code", "code_verifier", "redirect_uri", "refresh_token",
	"subject_token", "subject_token_type", "requested_token_type", "actor_token", "actor_token_type",
}

type ServiceConfig struct {
	ClientID string
	Auth     ClientAuth
	DPoPKey  crypto.Signer

	OmitResource    bool
	TokenParameters map[string]string
}

type ServiceClient struct {
	issuer   *Issuer
	endpoint *endpoint
	prover   *dpopProver
	shape    grantShape

	deletions *http.Client
	origins   *http.Client
}

type grantShape struct {
	omitResource bool
	parameters   map[string]string
}

func (profile Profile) grantShape(config ServiceConfig) (grantShape, error) {
	if !profile.isStandard() && (config.OmitResource || len(config.TokenParameters) > 0) {
		return grantShape{}, errors.New("isis: OmitResource and TokenParameters need a standard profile")
	}
	for name := range config.TokenParameters {
		if name == "" || slices.Contains(reservedTokenParameters, name) {
			return grantShape{}, fmt.Errorf("isis: TokenParameters cannot set %q", name)
		}
	}
	return grantShape{omitResource: config.OmitResource, parameters: maps.Clone(config.TokenParameters)}, nil
}

func (shape grantShape) complete(grant url.Values, resourceURI string, scopes []string) url.Values {
	if resourceURI != "" && !shape.omitResource {
		grant.Set("resource", resourceURI)
	}
	if len(scopes) > 0 {
		grant.Set("scope", strings.Join(scopes, " "))
	}
	for name, value := range shape.parameters {
		grant.Set(name, value)
	}
	return grant
}

func (issuer *Issuer) Service(config ServiceConfig) (*ServiceClient, error) {
	if config.ClientID == "" {
		return nil, errors.New("isis: ClientID is required")
	}
	if config.Auth == nil {
		return nil, errors.New("isis: client authentication is required")
	}
	if !config.Auth.confidential() {
		return nil, errPublicClient
	}
	if err := config.Auth.validate(); err != nil {
		return nil, err
	}
	shape, err := issuer.profile.grantShape(config)
	if err != nil {
		return nil, err
	}
	var prover *dpopProver
	if config.DPoPKey != nil {
		var err error
		if prover, err = newDPoPProver(config.DPoPKey); err != nil {
			return nil, err
		}
	}
	tokenEndpoint, err := issuer.tokenEndpoint(config.ClientID, config.Auth, prover)
	if err != nil {
		return nil, err
	}
	client := &ServiceClient{issuer: issuer, endpoint: tokenEndpoint, prover: prover, shape: shape}
	client.deletions = client.Client(context.Background(), issuer.url+builtInResourcePath, accountDeletionsScope)
	client.origins = client.Client(context.Background(), issuer.url+builtInResourcePath, applicationOriginScope)
	return client, nil
}

type clientCredentialsSource struct {
	ctx      context.Context
	endpoint *endpoint
	shape    grantShape
	resource string
	scopes   []string
}

func (source clientCredentialsSource) Token() (*oauth2.Token, error) {
	form := source.shape.complete(url.Values{"grant_type": {grantClientCredentials}}, source.resource, source.scopes)
	return source.endpoint.token(source.ctx, form)
}

type renewingSource struct {
	fetch oauth2.TokenSource
	now   func() time.Time

	mu      sync.Mutex
	current *oauth2.Token
}

func (source *renewingSource) Token() (*oauth2.Token, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	if source.reusable() {
		return source.current, nil
	}
	token, err := source.fetch.Token()
	if err != nil {
		return nil, err
	}
	source.current = token
	return token, nil
}

func (source *renewingSource) reusable() bool {
	return source.current != nil && !source.current.Expiry.IsZero() && source.current.Expiry.Add(-tokenRenewalMargin).After(source.now())
}

func (client *ServiceClient) TokenSource(ctx context.Context, resourceURI string, scopes ...string) oauth2.TokenSource {
	source := clientCredentialsSource{ctx: ctx, endpoint: client.endpoint, shape: client.shape, resource: resourceURI, scopes: scopes}
	return &renewingSource{fetch: source, now: client.issuer.now}
}

func (client *ServiceClient) Client(ctx context.Context, resourceURI string, scopes ...string) *http.Client {
	base := client.issuer.client
	return &http.Client{
		Timeout:       base.Timeout,
		CheckRedirect: refuseRedirects,
		Transport: &authorizingTransport{
			base:   base.Transport,
			source: client.TokenSource(ctx, resourceURI, scopes...),
			prover: client.prover,
			clock:  client.issuer.now,
			target: resourceTarget{resourceURI: resourceURI, allowInsecure: client.issuer.allowInsecure},
		},
	}
}

func (client *ServiceClient) Exchange(ctx context.Context, subjectToken string, targetURI string, scopes ...string) (*oauth2.Token, error) {
	form := client.shape.complete(url.Values{
		"grant_type":           {grantTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {tokenTypeAccessToken},
		"requested_token_type": {tokenTypeAccessToken},
	}, targetURI, scopes)
	return client.endpoint.token(ctx, form)
}

type authorizingTransport struct {
	base   http.RoundTripper
	source oauth2.TokenSource
	prover *dpopProver
	clock  func() time.Time
	target resourceTarget
}

type resourceTarget struct {
	resourceURI   string
	allowInsecure bool
}

func (target resourceTarget) admits(requested *url.URL) bool {
	resource, err := url.Parse(target.resourceURI)
	if err != nil || resource.Host == "" || originOf(resource) != originOf(requested) {
		return false
	}
	return target.allowInsecure || strings.EqualFold(requested.Scheme, "https")
}

func (transport *authorizingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !transport.target.admits(request.URL) {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, ErrTargetOutsideResource
	}
	token, err := transport.source.Token()
	if err != nil {
		return nil, err
	}
	response, err := transport.send(request, token)
	if err != nil || !transport.retriable(request, response) {
		return response, err
	}
	response.Body.Close()
	retry, err := rewind(request)
	if err != nil {
		return nil, err
	}
	return transport.send(retry, token)
}

func (transport *authorizingTransport) send(request *http.Request, token *oauth2.Token) (*http.Response, error) {
	authorized := request.Clone(request.Context())
	authorized.Header.Set("Authorization", token.Type()+" "+token.AccessToken)
	if strings.EqualFold(token.Type(), schemeDPoP) {
		if transport.prover == nil {
			return nil, errors.New("isis: the access token is DPoP-bound but no DPoPKey is configured")
		}
		proof, err := transport.prover.proof(request.Method, request.URL, token.AccessToken, transport.clock())
		if err != nil {
			return nil, err
		}
		authorized.Header.Set(headerDPoP, proof)
	}
	response, err := transport.roundTripper().RoundTrip(authorized)
	if err == nil && transport.prover != nil {
		transport.prover.remember(request.URL, response.Header.Get(headerDPoPNonce))
	}
	return response, err
}

func (transport *authorizingTransport) retriable(request *http.Request, response *http.Response) bool {
	if transport.prover == nil || response.Header.Get(headerDPoPNonce) == "" {
		return false
	}
	if request.Body != nil && request.Body != http.NoBody && request.GetBody == nil {
		return false
	}
	failure := ParseChallenge(response.Header)
	return failure != nil && failure.Code == codeUseDPoPNonce
}

func (transport *authorizingTransport) roundTripper() http.RoundTripper {
	if transport.base == nil {
		return http.DefaultTransport
	}
	return transport.base
}

func rewind(request *http.Request) (*http.Request, error) {
	retry := request.Clone(request.Context())
	if request.GetBody == nil {
		return retry, nil
	}
	body, err := request.GetBody()
	retry.Body = body
	return retry, err
}
