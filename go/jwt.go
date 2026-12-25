package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	typeAssertion   = "isis-assertion+jwt"
	typeAccessToken = "at+jwt"
	typeLogoutToken = "logout+jwt"
)

type typedVerifier struct {
	issuer   *Issuer
	types    []string
	audience string
}

func (issuer *Issuer) typedVerifier(audience string, types ...string) typedVerifier {
	return typedVerifier{issuer: issuer, types: types, audience: audience}
}

func (verifier typedVerifier) verify(ctx context.Context, raw string) ([]byte, error) {
	profile := verifier.issuer.profile
	signed, err := jose.ParseSignedCompact(raw, verifier.issuer.algorithms)
	if err != nil || len(signed.Signatures) != 1 {
		return nil, parseFailure(err)
	}
	if !profile.matchesType(verifier.types, signed.Signatures[0].Header.ExtraHeaders) {
		return nil, fmt.Errorf("%w: expected %s", ErrWrongType, strings.Join(verifier.types, " or "))
	}
	payload, err := verifier.issuer.keys.verify(ctx, signed)
	if err != nil {
		return nil, err
	}
	var standard jwt.Claims
	if err := json.Unmarshal(payload, &standard); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := verifier.validate(standard); err != nil {
		return nil, err
	}
	return payload, nil
}

func parseFailure(err error) error {
	var unexpected *jose.ErrUnexpectedSignatureAlgorithm
	if errors.As(err, &unexpected) {
		return fmt.Errorf("%w: %v", ErrDisallowedAlgorithm, err)
	}
	return fmt.Errorf("%w: %v", ErrMalformed, err)
}

// refusedFrom is the first instant at which the verifier no longer accepts a token that expires at
// expiry: one nanosecond past exp plus the clock leeway, the last instant it accepts. go-jose's
// ValidateWithLeeway in validate refuses only when the time less the leeway is after exp, so a
// token is still accepted at exp plus the leeway exactly.
func (verifier typedVerifier) refusedFrom(expiry time.Time) time.Time {
	return expiry.Add(verifier.issuer.leeway).Add(time.Nanosecond)
}

func (verifier typedVerifier) validate(claims jwt.Claims) error {
	if claims.Expiry == nil || claims.IssuedAt == nil {
		return fmt.Errorf("%w: exp and iat are required", ErrMalformed)
	}
	err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      verifier.issuer.url,
		AnyAudience: jwt.Audience{verifier.audience},
		Time:        verifier.issuer.now(),
	}, verifier.issuer.leeway)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, jwt.ErrExpired):
		return ErrExpired
	case errors.Is(err, jwt.ErrNotValidYet), errors.Is(err, jwt.ErrIssuedInTheFuture):
		return ErrNotYetValid
	case errors.Is(err, jwt.ErrInvalidAudience):
		return ErrAudience
	case errors.Is(err, jwt.ErrInvalidIssuer):
		return errTokenIssuer
	}
	return fmt.Errorf("%w: %v", ErrMalformed, err)
}
