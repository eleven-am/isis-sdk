package isistest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type DPoPProof struct {
	Method          string
	URL             string
	Nonce           string
	AccessTokenHash string
	ID              string
	IssuedAt        int64
	Thumbprint      string
}

func ParseDPoPProof(proof string) (DPoPProof, error) {
	signed, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA})
	if err != nil || len(signed.Signatures) != 1 {
		return DPoPProof{}, errors.New("unreadable proof")
	}
	header := signed.Signatures[0].Header
	if header.ExtraHeaders[jose.HeaderType] != "dpop+jwt" || header.JSONWebKey == nil || !header.JSONWebKey.IsPublic() {
		return DPoPProof{}, errors.New("proof header is not a DPoP header")
	}
	payload, err := signed.Verify(header.JSONWebKey)
	if err != nil {
		return DPoPProof{}, err
	}
	var claims struct {
		ID          string `json:"jti"`
		Method      string `json:"htm"`
		URL         string `json:"htu"`
		IssuedAt    int64  `json:"iat"`
		Nonce       string `json:"nonce"`
		AccessToken string `json:"ath"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return DPoPProof{}, err
	}
	thumbprint, err := header.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return DPoPProof{}, err
	}
	return DPoPProof{
		Method: claims.Method, URL: claims.URL, Nonce: claims.Nonce, AccessTokenHash: claims.AccessToken,
		ID: claims.ID, IssuedAt: claims.IssuedAt, Thumbprint: base64.RawURLEncoding.EncodeToString(thumbprint),
	}, nil
}

func ProofOf(request *http.Request) (DPoPProof, error) {
	return ParseDPoPProof(request.Header.Get("DPoP"))
}

func AccessTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

type ProofSpec struct {
	Key         crypto.Signer
	Method      string
	URL         string
	AccessToken string
	IssuedAt    time.Time
}

func SignDPoPProof(t testing.TB, spec ProofSpec) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: proofAlgorithm(t, spec.Key), Key: spec.Key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"),
	)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := spec.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}
	claims := map[string]any{"jti": randomID(), "htm": spec.Method, "htu": spec.URL, "iat": issuedAt.Unix()}
	if spec.AccessToken != "" {
		claims["ath"] = AccessTokenHash(spec.AccessToken)
	}
	proof, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func ProofThumbprint(t testing.TB, key crypto.Signer) string {
	t.Helper()
	digest, err := (&jose.JSONWebKey{Key: key.Public()}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(digest)
}

func proofAlgorithm(t testing.TB, key crypto.Signer) jose.SignatureAlgorithm {
	t.Helper()
	switch key.(type) {
	case *ecdsa.PrivateKey:
		return jose.ES256
	case *rsa.PrivateKey:
		return jose.RS256
	case ed25519.PrivateKey:
		return jose.EdDSA
	}
	t.Fatalf("unsupported proof key type %T", key)
	return ""
}
