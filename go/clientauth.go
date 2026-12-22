package isis

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	clientAssertionType     = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	clientAssertionLifetime = 60 * time.Second

	methodClientSecretBasic = "client_secret_basic"
	methodClientSecretPost  = "client_secret_post"
)

type ClientAuth interface {
	validate() error
	apply(request *clientRequest) error
	confidential() bool
}

type clientRequest struct {
	clientID   string
	audience   string
	now        time.Time
	postSecret bool
	form       url.Values
	header     http.Header
}

type secretAuth struct {
	secret string
}

func ClientSecret(secret string) ClientAuth {
	return secretAuth{secret: secret}
}

func (auth secretAuth) confidential() bool { return true }

func (auth secretAuth) validate() error {
	if auth.secret == "" {
		return errors.New("isis: a client secret is required")
	}
	return nil
}

func (auth secretAuth) apply(request *clientRequest) error {
	if request.postSecret {
		request.form.Set("client_secret", auth.secret)
		return nil
	}
	credentials := url.QueryEscape(request.clientID) + ":" + url.QueryEscape(auth.secret)
	request.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credentials)))
	return nil
}

type privateKeyAuth struct {
	key   crypto.Signer
	keyID string
}

func PrivateKey(key crypto.Signer, keyID string) ClientAuth {
	return privateKeyAuth{key: key, keyID: keyID}
}

func (auth privateKeyAuth) signer() (*tokenSigner, error) {
	return newTokenSigner(auth.key, auth.keyID, []jose.SignatureAlgorithm{jose.RS256, jose.ES256}, "JWT", false)
}

func (auth privateKeyAuth) confidential() bool { return true }

func (auth privateKeyAuth) validate() error {
	_, err := auth.signer()
	return err
}

type clientAssertionClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ID        string `json:"jti"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	Expiry    int64  `json:"exp"`
}

func (auth privateKeyAuth) apply(request *clientRequest) error {
	signer, err := auth.signer()
	if err != nil {
		return err
	}
	identifier, err := randomToken()
	if err != nil {
		return err
	}
	assertion, err := signer.sign(clientAssertionClaims{
		Issuer:    request.clientID,
		Subject:   request.clientID,
		Audience:  request.audience,
		ID:        identifier,
		IssuedAt:  request.now.Unix(),
		NotBefore: request.now.Unix(),
		Expiry:    request.now.Add(clientAssertionLifetime).Unix(),
	})
	if err != nil {
		return err
	}
	request.form.Set("client_assertion_type", clientAssertionType)
	request.form.Set("client_assertion", assertion)
	return nil
}

type publicAuth struct{}

func PublicClient() ClientAuth {
	return publicAuth{}
}

func (publicAuth) confidential() bool { return false }

func (publicAuth) validate() error { return nil }

func (publicAuth) apply(*clientRequest) error { return nil }

func randomToken() (string, error) {
	buffer := make([]byte, 24)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}
