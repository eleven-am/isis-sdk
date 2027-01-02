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

	jose "github.com/go-jose/go-jose/v4"
)

const (
	maxLeeway      = 30 * time.Second
	defaultLeeway  = maxLeeway
	defaultTimeout = 10 * time.Second

	openIDDiscoveryPath = "/.well-known/openid-configuration"
	oauthMetadataPath   = "/.well-known/oauth-authorization-server"
)

type options struct {
	client *http.Client
	leeway time.Duration
	clock  func() time.Time

	profile Profile

	allowInsecure bool
	replays       ReplayStore

	keyMaxAge          time.Duration
	keyRefetchInterval time.Duration
	keyExpiry          time.Duration
}

type Option func(*options)

func WithHTTPClient(client *http.Client) Option {
	return func(settings *options) { settings.client = client }
}

func WithAllowInsecureRequests() Option {
	return func(settings *options) { settings.allowInsecure = true }
}

func WithReplayStore(store ReplayStore) Option {
	return func(settings *options) { settings.replays = store }
}

func WithProfile(profile Profile) Option {
	return func(settings *options) { settings.profile = profile }
}

// WithLeeway sets the clock tolerance between zero and 30 seconds, inclusive.
func WithLeeway(leeway time.Duration) Option {
	return func(settings *options) { settings.leeway = leeway }
}

func WithClock(clock func() time.Time) Option {
	return func(settings *options) { settings.clock = clock }
}

func WithKeyMaxAge(maxAge time.Duration) Option {
	return func(settings *options) { settings.keyMaxAge = maxAge }
}

func WithKeyRefetchInterval(interval time.Duration) Option {
	return func(settings *options) { settings.keyRefetchInterval = interval }
}

func WithKeyExpiry(expiry time.Duration) Option {
	return func(settings *options) { settings.keyExpiry = expiry }
}

type IssuerMetadata struct {
	Issuer                            string   `json:"issuer"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	BackchannelAuthenticationEndpoint string   `json:"backchannel_authentication_endpoint"`
	BackchannelDeliveryModes          []string `json:"backchannel_token_delivery_modes_supported"`
	IntrospectionEndpoint             string   `json:"introspection_endpoint"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	EndSessionEndpoint                string   `json:"end_session_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	IssuerParameter                   bool     `json:"authorization_response_iss_parameter_supported"`

	SigningAlgorithms                []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethods         []string `json:"token_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthMethods []string `json:"introspection_endpoint_auth_methods_supported"`
}

type Issuer struct {
	url           string
	openIDConnect bool
	algorithms    []jose.SignatureAlgorithm
	metadata      IssuerMetadata
	client        *http.Client
	leeway        time.Duration
	clock         func() time.Time
	profile       Profile
	allowInsecure bool
	keys          *keySet
	proofs        *dpopVerifier
	replays       ReplayStore
}

func Discover(ctx context.Context, issuerURL string, settings ...Option) (*Issuer, error) {
	configured, err := resolveOptions(settings)
	if err != nil {
		return nil, err
	}
	if !configured.allowInsecure && !usesHTTPS(issuerURL) {
		return nil, insecureAddress("the issuer URL")
	}
	discovered, err := discoverMetadata(ctx, configured, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("isis: discovery of %s failed: %w", issuerURL, err)
	}
	if discovered.document.Issuer != issuerURL {
		return nil, fmt.Errorf("%w: the discovery document of %s names %s", ErrIssuerMismatch, issuerURL, discovered.document.Issuer)
	}
	return newIssuer(discovered.document, discovered.openIDConnect, configured)
}

var errMetadataNotFound = errors.New("the discovery endpoint answered 404")

type discoveredMetadata struct {
	document      IssuerMetadata
	openIDConnect bool
}

func discoverMetadata(ctx context.Context, configured options, issuerURL string) (discoveredMetadata, error) {
	document, err := readMetadata(ctx, configured.client, strings.TrimSuffix(issuerURL, "/")+openIDDiscoveryPath)
	if !errors.Is(err, errMetadataNotFound) || !configured.profile.acceptsDiscoveryFallback() {
		return discoveredMetadata{document: document, openIDConnect: true}, err
	}
	location, err := oauthMetadataLocation(issuerURL)
	if err != nil {
		return discoveredMetadata{}, err
	}
	document, err = readMetadata(ctx, configured.client, location)
	return discoveredMetadata{document: document}, err
}

func oauthMetadataLocation(issuerURL string) (string, error) {
	issuer, err := url.Parse(issuerURL)
	if err != nil {
		return "", err
	}
	return issuer.Scheme + "://" + issuer.Host + oauthMetadataPath + strings.TrimSuffix(issuer.EscapedPath(), "/"), nil
}

func readMetadata(ctx context.Context, client *http.Client, location string) (IssuerMetadata, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return IssuerMetadata{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return IssuerMetadata{}, err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return IssuerMetadata{}, errMetadataNotFound
	default:
		return IssuerMetadata{}, fmt.Errorf("the discovery endpoint answered %d", response.StatusCode)
	}
	var document IssuerMetadata
	if err := json.NewDecoder(io.LimitReader(response.Body, responseLimit)).Decode(&document); err != nil {
		return IssuerMetadata{}, fmt.Errorf("discovery document unreadable: %w", err)
	}
	return document, nil
}

func NewIssuer(metadata IssuerMetadata, settings ...Option) (*Issuer, error) {
	configured, err := resolveOptions(settings)
	if err != nil {
		return nil, err
	}
	return newIssuer(metadata, true, configured)
}

func resolveOptions(settings []Option) (options, error) {
	configured := options{
		profile:            ProfileIsis(),
		leeway:             defaultLeeway,
		clock:              time.Now,
		keyMaxAge:          defaultKeyMaxAge,
		keyRefetchInterval: defaultKeyRefetchInterval,
		keyExpiry:          defaultKeyExpiry,
	}
	for _, apply := range settings {
		apply(&configured)
	}
	if !configured.profile.isBuilt() {
		return options{}, errors.New("isis: the profile must come from ProfileIsis or Standard")
	}
	configured.client = withoutRedirects(configured.client)
	switch {
	case configured.leeway < 0 || configured.leeway > maxLeeway:
		return options{}, fmt.Errorf("isis: the clock leeway must be between zero and 30 seconds, got %s", configured.leeway)
	case configured.keyMaxAge < configured.keyRefetchInterval:
		return options{}, fmt.Errorf("isis: the key max age %s is shorter than the key refetch interval %s", configured.keyMaxAge, configured.keyRefetchInterval)
	case configured.keyExpiry < configured.keyMaxAge:
		return options{}, fmt.Errorf("isis: the key expiry %s is shorter than the key max age %s; raise it with WithKeyExpiry", configured.keyExpiry, configured.keyMaxAge)
	}
	return configured, nil
}

func withoutRedirects(supplied *http.Client) *http.Client {
	if supplied == nil {
		supplied = &http.Client{Timeout: defaultTimeout}
	}
	client := *supplied
	client.CheckRedirect = refuseRedirects
	return &client
}

func refuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newIssuer(document IssuerMetadata, openIDConnect bool, configured options) (*Issuer, error) {
	if err := document.require(); err != nil {
		return nil, err
	}
	if !configured.allowInsecure {
		if err := document.requireSecure(configured.profile); err != nil {
			return nil, err
		}
	}
	algorithms, err := configured.profile.signingAlgorithms(document.SigningAlgorithms)
	if err != nil {
		return nil, err
	}
	replays := configured.replays
	if replays == nil {
		replays = clockedReplays{replays: processReplays, now: configured.clock}
	}
	return &Issuer{
		url:           document.Issuer,
		openIDConnect: openIDConnect,
		algorithms:    algorithms,
		metadata:      document,
		client:        configured.client,
		leeway:        configured.leeway,
		clock:         configured.clock,
		profile:       configured.profile,
		allowInsecure: configured.allowInsecure,
		proofs:        newDPoPVerifier(configured.clock, replays),
		replays:       replays,
		keys:          newKeySet(document.JWKSURI, configured.client, configured.keyMaxAge, configured.keyRefetchInterval, configured.keyExpiry),
	}, nil
}

func (document IssuerMetadata) require() error {
	switch {
	case document.Issuer == "":
		return errors.New("isis: the issuer metadata has no issuer")
	case document.JWKSURI == "":
		return errors.New("isis: the issuer metadata has no jwks_uri")
	}
	return nil
}

func (document IssuerMetadata) requireSecure(profile Profile) error {
	addresses := []struct{ name, address string }{
		{"jwks_uri", document.JWKSURI},
		{"token_endpoint", document.TokenEndpoint},
		{"introspection_endpoint", document.IntrospectionEndpoint},
		{"authorization_endpoint", document.AuthorizationEndpoint},
		{"end_session_endpoint", document.EndSessionEndpoint},
		{"userinfo_endpoint", document.UserInfoEndpoint},
	}
	if !profile.isStandard() || strings.Contains(document.Issuer, "://") {
		addresses = append(addresses, struct{ name, address string }{"issuer", document.Issuer})
	}
	for _, entry := range addresses {
		if entry.address != "" && !usesHTTPS(entry.address) {
			return insecureAddress(entry.name)
		}
	}
	return nil
}

func usesHTTPS(address string) bool {
	return strings.HasPrefix(strings.ToLower(address), "https://")
}

func insecureAddress(name string) error {
	return fmt.Errorf("isis: %s must use https unless WithAllowInsecureRequests is set", name)
}

func (issuer *Issuer) Ready(ctx context.Context) error {
	_, err := issuer.keys.held(ctx)
	return err
}

func (issuer *Issuer) URL() string {
	return issuer.url
}

func (issuer *Issuer) now() time.Time {
	return issuer.clock()
}
