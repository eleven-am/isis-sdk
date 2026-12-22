package isis

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const (
	flowCookieName     = "__Host-isis_flow"
	flowCookieLifetime = 10 * time.Minute
)

type flow struct {
	State     string   `json:"state"`
	Nonce     string   `json:"nonce"`
	Verifier  string   `json:"verifier"`
	ReturnTo  string   `json:"return_to"`
	MaxAge    *int64   `json:"max_age,omitempty"`
	ACRValues []string `json:"acr_values,omitempty"`
	Expires   int64    `json:"exp"`
}

type flowSealer struct {
	aead cipher.AEAD
}

func newFlowSealer(key [32]byte) (flowSealer, error) {
	if key == [32]byte{} {
		return flowSealer{}, errors.New("isis: StateKey must be 32 random bytes, not the zero key")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return flowSealer{}, err
	}
	aead, err := cipher.NewGCM(block)
	return flowSealer{aead: aead}, err
}

func (sealer flowSealer) seal(current flow) (string, error) {
	plaintext, err := encodeFlow(current)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, sealer.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := sealer.aead.Seal(nonce, nonce, plaintext, []byte(flowCookieName))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func encodeFlow(current flow) ([]byte, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(current)
	return encoded.Bytes(), err
}

func (sealer flowSealer) open(value string, now time.Time) (flow, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) < sealer.aead.NonceSize() {
		return flow{}, ErrStateMismatch
	}
	nonce, ciphertext := sealed[:sealer.aead.NonceSize()], sealed[sealer.aead.NonceSize():]
	plaintext, err := sealer.aead.Open(nil, nonce, ciphertext, []byte(flowCookieName))
	if err != nil {
		return flow{}, ErrStateMismatch
	}
	var current flow
	if err := json.Unmarshal(plaintext, &current); err != nil || now.Unix() > current.Expires {
		return flow{}, ErrStateMismatch
	}
	return current, nil
}

func flowCookie(value string, lifetime time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     flowCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(lifetime.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func clearFlowCookie(response http.ResponseWriter) {
	cookie := flowCookie("", 0)
	cookie.MaxAge = -1
	http.SetCookie(response, cookie)
}
