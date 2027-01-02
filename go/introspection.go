package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"
)

type Introspection struct {
	ClientID string
	Auth     ClientAuth
}

type introspectionResponse struct {
	Active    bool         `json:"active"`
	Issuer    *string      `json:"iss"`
	Audience  jwt.Audience `json:"aud"`
	TokenType string       `json:"token_type"`
}

func (issuer *Issuer) introspectionEndpoint(config Introspection) (*endpoint, error) {
	switch {
	case config.ClientID == "" || config.Auth == nil:
		return nil, errors.New("isis: introspection needs a ClientID and client authentication")
	case issuer.metadata.IntrospectionEndpoint == "":
		return nil, errors.New("isis: the issuer does not advertise an introspection_endpoint")
	}
	if !config.Auth.confidential() {
		return nil, errPublicClient
	}
	if err := config.Auth.validate(); err != nil {
		return nil, err
	}
	methods := issuer.metadata.IntrospectionEndpointAuthMethods
	if methods == nil {
		methods = issuer.metadata.TokenEndpointAuthMethods
	}
	return &endpoint{
		issuer:            issuer,
		url:               issuer.metadata.IntrospectionEndpoint,
		clientID:          config.ClientID,
		auth:              config.Auth,
		postSecret:        issuer.profile.postsClientSecret(methods),
		assertionAudience: issuer.profile.assertionAudience(issuer.url, issuer.metadata.IntrospectionEndpoint),
	}, nil
}

func (resource *Resource) introspect(ctx context.Context, token string) (callerClaims, error) {
	if resource.inactive.contains(token, resource.issuer.now()) {
		return callerClaims{}, fmt.Errorf("%w: token is not active", ErrInvalidToken)
	}
	response, err := resource.introspection.post(ctx, url.Values{"token": {token}, "token_type_hint": {"access_token"}})
	if err != nil {
		return callerClaims{}, fmt.Errorf("%w: %v", ErrIntrospectionUnavailable, err)
	}
	if response.status != http.StatusOK {
		return callerClaims{}, fmt.Errorf("%w: %v", ErrIntrospectionUnavailable, response.failure())
	}
	var decoded introspectionResponse
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		return callerClaims{}, fmt.Errorf("%w: unreadable response", ErrIntrospectionUnavailable)
	}
	if !decoded.Active {
		resource.inactive.add(token, resource.issuer.now())
		return callerClaims{}, fmt.Errorf("%w: token is not active", ErrInvalidToken)
	}
	if err := resource.issuer.profile.checkIntrospectionIssuer(decoded.Issuer, resource.issuer.url); err != nil {
		return callerClaims{}, err
	}
	if !slices.Contains(decoded.Audience, resource.audience) {
		return callerClaims{}, ErrAudience
	}
	claims, err := resource.issuer.profile.decodeClaims(response.body)
	if err != nil {
		return callerClaims{}, err
	}
	if decoded.declaresDPoP() != (claims.thumbprint() != "") {
		return callerClaims{}, errBindingDisagrees
	}
	return claims, nil
}

func (response introspectionResponse) declaresDPoP() bool {
	return strings.EqualFold(response.TokenType, schemeDPoP)
}
