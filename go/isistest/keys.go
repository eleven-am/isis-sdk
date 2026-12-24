package isistest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net/http"

	jose "github.com/go-jose/go-jose/v4"
)

func (server *Server) RotateKey() {
	private := server.generateKey()
	server.mu.Lock()
	defer server.mu.Unlock()
	server.keys = []*signingKey{{private: private, algorithm: server.algorithm, id: "isis-" + randomUUID()}}
}

func (server *Server) generateKey() crypto.Signer {
	var (
		private crypto.Signer
		err     error
	)
	switch server.algorithm {
	case jose.RS256:
		private, err = rsa.GenerateKey(rand.Reader, signingKeyBits)
	case jose.ES256:
		private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.EdDSA:
		_, private, err = ed25519.GenerateKey(rand.Reader)
	default:
		server.t.Fatalf("isistest: unsupported signing algorithm %q", server.algorithm)
	}
	if err != nil {
		server.t.Fatal(err)
	}
	return private
}

func (server *Server) JWKSFetches() int {
	return int(server.jwks.Load())
}

func (server *Server) keySet(response http.ResponseWriter, _ *http.Request) {
	server.jwks.Add(1)
	server.mu.Lock()
	set := jose.JSONWebKeySet{}
	for _, key := range server.keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: key.private.Public(), KeyID: key.id, Algorithm: string(key.algorithm), Use: "sig"})
	}
	server.mu.Unlock()
	writeJSON(response, http.StatusOK, set)
}
