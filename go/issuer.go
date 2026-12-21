package isis

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	defaultLeeway  = 30 * time.Second
	defaultTimeout = 10 * time.Second
)

type options struct {
	client *http.Client
	leeway time.Duration
	clock  func() time.Time

	profile Profile

	allowInsecure bool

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

func WithProfile(profile Profile) Option {
	return func(settings *options) { settings.profile = profile }
}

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
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	TokenEndpoint         string `json:"token_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	IssuerParameter       bool   `json:"authorization_response_iss_parameter_supported"`
}

type Issuer struct {
	url      string
	metadata IssuerMetadata
	client   *http.Client
	leeway   time.Duration
	clock    func() time.Time
	profile  Profile
	keys     *keySet
	proofs   *dpopVerifier
}

func Discover(ctx context.Context, issuerURL string, settings ...Option) (*Issuer, error) {
	configured, err := resolveOptions(settings)
	if err != nil {
		return nil, err
	}
	issuerURL = strings.TrimRight(issuerURL, "/")
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, configured.client), issuerURL)
	if err != nil {
		return nil, fmt.Errorf("isis: discovery of %s failed: %w", issuerURL, err)
	}
	var document IssuerMetadata
	if err := provider.Claims(&document); err != nil {
		return nil, fmt.Errorf("isis: discovery document unreadable: %w", err)
	}
	document.Issuer = issuerURL
	return newIssuer(document, configured)
}

func NewIssuer(metadata IssuerMetadata, settings ...Option) (*Issuer, error) {
	configured, err := resolveOptions(settings)
	if err != nil {
		return nil, err
	}
	return newIssuer(metadata, configured)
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
	if configured.client == nil {
		configured.client = &http.Client{Timeout: defaultTimeout}
	}
	switch {
	case configured.keyMaxAge < configured.keyRefetchInterval:
		return options{}, fmt.Errorf("isis: the key max age %s is shorter than the key refetch interval %s", configured.keyMaxAge, configured.keyRefetchInterval)
	case configured.keyExpiry < configured.keyMaxAge:
		return options{}, fmt.Errorf("isis: the key expiry %s is shorter than the key max age %s; raise it with WithKeyExpiry", configured.keyExpiry, configured.keyMaxAge)
	}
	return configured, nil
}

func newIssuer(document IssuerMetadata, configured options) (*Issuer, error) {
	document.Issuer = strings.TrimRight(document.Issuer, "/")
	if err := document.require(); err != nil {
		return nil, err
	}
	if !configured.allowInsecure {
		if err := document.requireSecure(configured.profile); err != nil {
			return nil, err
		}
	}
	return &Issuer{
		url:      document.Issuer,
		metadata: document,
		client:   configured.client,
		leeway:   configured.leeway,
		clock:    configured.clock,
		profile:  configured.profile,
		proofs:   newDPoPVerifier(configured.clock, processReplays),
		keys:     newKeySet(document.JWKSURI, configured.client, configured.profile.algorithms, configured.keyMaxAge, configured.keyRefetchInterval, configured.keyExpiry),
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
	}
	if !profile.isStandard() || strings.Contains(document.Issuer, "://") {
		addresses = append(addresses, struct{ name, address string }{"issuer", document.Issuer})
	}
	for _, entry := range addresses {
		if entry.address != "" && !strings.HasPrefix(strings.ToLower(entry.address), "https://") {
			return fmt.Errorf("isis: %s must use https unless WithAllowInsecureRequests is set", entry.name)
		}
	}
	return nil
}

func (issuer *Issuer) URL() string {
	return issuer.url
}

func (issuer *Issuer) now() time.Time {
	return issuer.clock()
}
