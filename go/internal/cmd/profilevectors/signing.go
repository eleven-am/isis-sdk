package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

type jwk struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Y         string `json:"y,omitempty"`
	Modulus   string `json:"n,omitempty"`
	Exponent  string `json:"e,omitempty"`
}

type signingKey interface {
	algorithm() string
	keyID() string
	sign(input []byte) []byte
	publicKey() jwk
}

type keyring struct {
	rsa signingKey
	ec  signingKey
	ed  signingKey
}

func loadKeyring() (keyring, error) {
	rsaKey, err := loadRSAKey()
	if err != nil {
		return keyring{}, err
	}
	ecKey, err := loadECKey()
	if err != nil {
		return keyring{}, err
	}
	edKey, err := loadEdKey()
	if err != nil {
		return keyring{}, err
	}
	return keyring{rsa: rsaKey, ec: ecKey, ed: edKey}, nil
}

func (ring keyring) publicKeys() []jwk {
	return []jwk{ring.rsa.publicKey(), ring.ec.publicKey(), ring.ed.publicKey()}
}

func base64url(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func leftPad(raw []byte, size int) []byte {
	padded := make([]byte, size)
	copy(padded[size-len(raw):], raw)
	return padded
}

type rsaSigningKey struct {
	key *rsa.PrivateKey
}

func loadRSAKey() (rsaSigningKey, error) {
	block, _ := pem.Decode([]byte(rsaPrivateKeyPEM))
	if block == nil {
		return rsaSigningKey{}, errors.New("the RSA key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return rsaSigningKey{}, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return rsaSigningKey{}, errors.New("the RSA key is not an RSA key")
	}
	return rsaSigningKey{key: key}, nil
}

func (key rsaSigningKey) algorithm() string { return "RS256" }
func (key rsaSigningKey) keyID() string     { return "rsa-test-1" }

func (key rsaSigningKey) sign(input []byte) []byte {
	digest := sha256.Sum256(input)
	signature, err := rsa.SignPKCS1v15(nil, key.key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return signature
}

func (key rsaSigningKey) publicKey() jwk {
	public := key.key.PublicKey
	return jwk{
		KeyType: "RSA", KeyID: key.keyID(), Use: "sig", Algorithm: key.algorithm(),
		Modulus:  base64url(public.N.Bytes()),
		Exponent: base64url(big.NewInt(int64(public.E)).Bytes()),
	}
}

type ecSigningKey struct {
	scalar []byte
	key    *ecdsa.PrivateKey
}

func loadECKey() (ecSigningKey, error) {
	scalar, err := hex.DecodeString(ecPrivateScalarHex)
	if err != nil {
		return ecSigningKey{}, err
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return ecSigningKey{}, err
	}
	return ecSigningKey{scalar: scalar, key: key}, nil
}

func (key ecSigningKey) algorithm() string { return "ES256" }
func (key ecSigningKey) keyID() string     { return "ec-test-1" }

func (key ecSigningKey) sign(input []byte) []byte {
	digest := sha256.Sum256(input)
	order := elliptic.P256().Params().N
	nonce := key.deterministicNonce(digest[:], order)
	nonceKey, err := ecdh.P256().NewPrivateKey(leftPad(nonce.Bytes(), 32))
	if err != nil {
		panic(err)
	}
	r := new(big.Int).SetBytes(nonceKey.PublicKey().Bytes()[1:33])
	r.Mod(r, order)
	secret := new(big.Int).SetBytes(key.scalar)
	s := new(big.Int).Mul(r, secret)
	s.Add(s, new(big.Int).SetBytes(digest[:]))
	s.Mul(s, new(big.Int).ModInverse(nonce, order))
	s.Mod(s, order)
	if !ecdsa.Verify(&key.key.PublicKey, digest[:], r, s) {
		panic("the deterministic ECDSA signature does not verify")
	}
	return append(leftPad(r.Bytes(), 32), leftPad(s.Bytes(), 32)...)
}

func (key ecSigningKey) deterministicNonce(digest []byte, order *big.Int) *big.Int {
	mac := hmac.New(sha256.New, key.scalar)
	mac.Write(digest)
	nonce := new(big.Int).SetBytes(mac.Sum(nil))
	nonce.Mod(nonce, new(big.Int).Sub(order, big.NewInt(1)))
	return nonce.Add(nonce, big.NewInt(1))
}

func (key ecSigningKey) publicKey() jwk {
	point, err := key.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return jwk{
		KeyType: "EC", KeyID: key.keyID(), Use: "sig", Algorithm: key.algorithm(), Curve: "P-256",
		X: base64url(point[1:33]), Y: base64url(point[33:65]),
	}
}

type edSigningKey struct {
	key ed25519.PrivateKey
}

func loadEdKey() (edSigningKey, error) {
	seed, err := hex.DecodeString(ed25519SeedHex)
	if err != nil {
		return edSigningKey{}, err
	}
	return edSigningKey{key: ed25519.NewKeyFromSeed(seed)}, nil
}

func (key edSigningKey) algorithm() string { return "EdDSA" }
func (key edSigningKey) keyID() string     { return "ed-test-1" }

func (key edSigningKey) sign(input []byte) []byte {
	return ed25519.Sign(key.key, input)
}

func (key edSigningKey) publicKey() jwk {
	public := key.key.Public().(ed25519.PublicKey)
	return jwk{KeyType: "OKP", KeyID: key.keyID(), Use: "sig", Algorithm: key.algorithm(), Curve: "Ed25519", X: base64url(public)}
}

type tokenHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid,omitempty"`
	Type      string `json:"typ,omitempty"`
}

func compactToken(header tokenHeader, claims map[string]any, sign func(input []byte) []byte) string {
	headerJSON := mustJSON(header)
	claimsJSON := mustJSON(claims)
	input := base64url(headerJSON) + "." + base64url(claimsJSON)
	return input + "." + base64url(sign([]byte(input)))
}

func mustJSON(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("encode %T: %v", value, err))
	}
	return encoded
}

func mint(key signingKey, tokenType string, claims map[string]any) string {
	header := tokenHeader{Algorithm: key.algorithm(), KeyID: key.keyID(), Type: tokenType}
	return compactToken(header, claims, key.sign)
}

func mintUnsecured(tokenType string, claims map[string]any) string {
	return compactToken(tokenHeader{Algorithm: "none", Type: tokenType}, claims, func([]byte) []byte { return nil })
}

func mintSymmetric(tokenType string, claims map[string]any) string {
	secret := []byte("profile-vectors-symmetric-secret")
	header := tokenHeader{Algorithm: "HS256", KeyID: "rsa-test-1", Type: tokenType}
	return compactToken(header, claims, func(input []byte) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write(input)
		return mac.Sum(nil)
	})
}

func tamperSignature(token string) string {
	position := len(token) - 12
	replacement := byte('A')
	if token[position] == replacement {
		replacement = 'B'
	}
	return token[:position] + string(replacement) + token[position+1:]
}
