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

	keyMaxAge          time.Duration
	keyRefetchInterval time.Duration
}

type Option func(*options)

func WithHTTPClient(client *http.Client) Option {
	return func(settings *options) { settings.client = client }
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

type metadata struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	IssuerParameter       bool   `json:"authorization_response_iss_parameter_supported"`
}

type Issuer struct {
	url      string
	metadata metadata
	client   *http.Client
	leeway   time.Duration
	clock    func() time.Time
	keys     *keySet
}

func Discover(ctx context.Context, issuerURL string, settings ...Option) (*Issuer, error) {
	configured := options{leeway: defaultLeeway, clock: time.Now, keyMaxAge: defaultKeyMaxAge, keyRefetchInterval: defaultKeyRefetchInterval}
	for _, apply := range settings {
		apply(&configured)
	}
	if configured.client == nil {
		configured.client = &http.Client{Timeout: defaultTimeout}
	}
	if configured.keyMaxAge < configured.keyRefetchInterval {
		return nil, fmt.Errorf("isis: the key max age %s is shorter than the key refetch interval %s", configured.keyMaxAge, configured.keyRefetchInterval)
	}
	issuerURL = strings.TrimRight(issuerURL, "/")
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, configured.client), issuerURL)
	if err != nil {
		return nil, fmt.Errorf("isis: discovery of %s failed: %w", issuerURL, err)
	}
	var document metadata
	if err := provider.Claims(&document); err != nil {
		return nil, fmt.Errorf("isis: discovery document unreadable: %w", err)
	}
	if err := document.require(); err != nil {
		return nil, err
	}
	return &Issuer{
		url:      issuerURL,
		metadata: document,
		client:   configured.client,
		leeway:   configured.leeway,
		clock:    configured.clock,
		keys:     newKeySet(document.JWKSURI, configured.client, configured.keyMaxAge, configured.keyRefetchInterval),
	}, nil
}

func (document metadata) require() error {
	switch {
	case document.JWKSURI == "":
		return errors.New("isis: discovery document has no jwks_uri")
	case document.TokenEndpoint == "":
		return errors.New("isis: discovery document has no token_endpoint")
	}
	return nil
}

func (issuer *Issuer) URL() string {
	return issuer.url
}

func (issuer *Issuer) now() time.Time {
	return issuer.clock()
}
