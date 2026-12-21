package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	typeAssertion   = "isis-assertion+jwt"
	typeAccessToken = "at+jwt"
	typeLogoutToken = "logout+jwt"
)

var signingAlgorithms = []jose.SignatureAlgorithm{jose.RS256}

type typedVerifier struct {
	issuer   *Issuer
	typ      string
	audience string
}

func (issuer *Issuer) typedVerifier(typ string, audience string) typedVerifier {
	return typedVerifier{issuer: issuer, typ: typ, audience: audience}
}

func (verifier typedVerifier) verify(ctx context.Context, raw string, extra any) (jwt.Claims, error) {
	signed, err := jose.ParseSignedCompact(raw, signingAlgorithms)
	if err != nil || len(signed.Signatures) != 1 {
		return jwt.Claims{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if signed.Signatures[0].Header.ExtraHeaders[jose.HeaderType] != verifier.typ {
		return jwt.Claims{}, fmt.Errorf("%w: expected %s", ErrWrongType, verifier.typ)
	}
	payload, err := verifier.issuer.keys.verify(ctx, signed)
	if err != nil {
		return jwt.Claims{}, err
	}
	var standard jwt.Claims
	if err := json.Unmarshal(payload, &standard); err != nil {
		return jwt.Claims{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if extra != nil {
		if err := json.Unmarshal(payload, extra); err != nil {
			return jwt.Claims{}, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
	}
	return standard, verifier.validate(standard)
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
