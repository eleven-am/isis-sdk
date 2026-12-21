package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
)

type Introspection struct {
	ClientID string
	Auth     ClientAuth
}

type introspectionResponse struct {
	Active   bool     `json:"active"`
	Issuer   string   `json:"iss"`
	Audience []string `json:"aud"`
	callerClaims
}

func (issuer *Issuer) introspectionEndpoint(config Introspection) (*endpoint, error) {
	switch {
	case config.ClientID == "" || config.Auth == nil:
		return nil, errors.New("isis: introspection needs a ClientID and client authentication")
	case issuer.metadata.IntrospectionEndpoint == "":
		return nil, errors.New("isis: the issuer does not advertise an introspection_endpoint")
	}
	if err := config.Auth.validate(); err != nil {
		return nil, err
	}
	return &endpoint{issuer: issuer, url: issuer.metadata.IntrospectionEndpoint, clientID: config.ClientID, auth: config.Auth}, nil
}

func (resource *Resource) introspect(ctx context.Context, token string) (Caller, error) {
	response, err := resource.introspection.post(ctx, url.Values{"token": {token}, "token_type_hint": {"access_token"}})
	if err != nil {
		return Caller{}, fmt.Errorf("%w: %v", ErrIntrospectionUnavailable, err)
	}
	if response.status != http.StatusOK {
		return Caller{}, fmt.Errorf("%w: %v", ErrIntrospectionUnavailable, response.failure())
	}
	var decoded introspectionResponse
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		return Caller{}, fmt.Errorf("%w: unreadable response", ErrIntrospectionUnavailable)
	}
	if !decoded.Active {
		return Caller{}, fmt.Errorf("%w: token is not active", ErrInvalidToken)
	}
	if decoded.Issuer != resource.issuer.url {
		return Caller{}, errTokenIssuer
	}
	if !slices.Contains(decoded.Audience, resource.uri) {
		return Caller{}, ErrAudience
	}
	if decoded.Confirmation != nil {
		return Caller{}, ErrSenderConstrained
	}
	return decoded.callerClaims.caller(CredentialOAuth)
}
