package isistest

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	jose "github.com/go-jose/go-jose/v4"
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
