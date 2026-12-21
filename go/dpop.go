package isis

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	dpopProofType   = "dpop+jwt"
	headerDPoP      = "DPoP"
	headerDPoPNonce = "DPoP-Nonce"
)

var dpopAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA}

type dpopProver struct {
	signer *tokenSigner
	nonces sync.Map
}

func newDPoPProver(key crypto.Signer) (*dpopProver, error) {
	signer, err := newTokenSigner(key, "", dpopAlgorithms, dpopProofType, true)
	if err != nil {
		return nil, err
	}
	return &dpopProver{signer: signer}, nil
}

type dpopClaims struct {
	ID          string `json:"jti"`
	Method      string `json:"htm"`
	URL         string `json:"htu"`
	IssuedAt    int64  `json:"iat"`
	Nonce       string `json:"nonce,omitempty"`
	AccessToken string `json:"ath,omitempty"`
}

func (prover *dpopProver) proof(method string, target *url.URL, accessToken string, issuedAt time.Time) (string, error) {
	identifier, err := randomToken()
	if err != nil {
		return "", err
	}
	claims := dpopClaims{
		ID:       identifier,
		Method:   method,
		URL:      proofTarget(target),
		IssuedAt: issuedAt.Unix(),
		Nonce:    prover.nonce(target),
	}
	if accessToken != "" {
		claims.AccessToken = accessTokenHash(accessToken)
	}
	return prover.signer.sign(claims)
}

func proofTarget(target *url.URL) string {
	stripped := *target
	stripped.RawQuery, stripped.Fragment, stripped.User = "", "", nil
	return stripped.String()
}

func accessTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (prover *dpopProver) nonce(target *url.URL) string {
	nonce, _ := prover.nonces.Load(target.Scheme + "://" + target.Host)
	text, _ := nonce.(string)
	return text
}

func (prover *dpopProver) remember(target *url.URL, nonce string) {
	if nonce != "" {
		prover.nonces.Store(target.Scheme+"://"+target.Host, nonce)
	}
}
