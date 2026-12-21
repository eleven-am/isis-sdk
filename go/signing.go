package isis

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type tokenSigner struct {
	signer jose.Signer
}

func newTokenSigner(key crypto.Signer, keyID string, accepted []jose.SignatureAlgorithm, tokenType string, embedKey bool) (*tokenSigner, error) {
	algorithm, err := algorithmOf(key)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(accepted, algorithm) {
		return nil, fmt.Errorf("isis: %s keys are not accepted here (accepted: %v)", algorithm, accepted)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: algorithm, Key: jose.JSONWebKey{Key: key, KeyID: keyID}},
		(&jose.SignerOptions{EmbedJWK: embedKey}).WithType(jose.ContentType(tokenType)),
	)
	if err != nil {
		return nil, fmt.Errorf("isis: signing key unusable: %w", err)
	}
	return &tokenSigner{signer: signer}, nil
}

func algorithmOf(key crypto.Signer) (jose.SignatureAlgorithm, error) {
	switch typed := key.(type) {
	case *rsa.PrivateKey:
		return jose.RS256, nil
	case *ecdsa.PrivateKey:
		if typed.Curve == elliptic.P256() {
			return jose.ES256, nil
		}
		return "", errors.New("isis: only P-256 ECDSA keys are supported")
	case ed25519.PrivateKey:
		return jose.EdDSA, nil
	case nil:
		return "", errors.New("isis: a signing key is required")
	}
	return "", fmt.Errorf("isis: unsupported signing key type %T", key)
}

func (signer *tokenSigner) sign(claims any) (string, error) {
	return jwt.Signed(signer.signer).Claims(claims).Serialize()
}
