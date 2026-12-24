package isistest

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func (server *Server) idToken(granted authorization, accessToken string) string {
	claims := server.StandardClaims(granted.client.ID, time.Hour)
	login := granted.login
	claims["sub"], claims["nonce"] = login.Subject, granted.nonce
	switch {
	case server.nullSessionID:
		claims["sid"] = nil
	case !server.omitSessionID:
		claims["sid"] = login.SessionID
	}
	scopes := strings.Fields(granted.scope)
	if slices.Contains(scopes, "profile") {
		setUnlessEmpty(claims, "name", login.Name)
		setUnlessEmpty(claims, "given_name", login.GivenName)
		setUnlessEmpty(claims, "family_name", login.FamilyName)
	}
	if slices.Contains(scopes, "email") && login.Email != "" {
		claims["email"], claims["email_verified"] = login.Email, login.EmailVerified
	}
	if slices.Contains(scopes, "groups") {
		claims["groups"] = nonNil(login.Groups)
	}
	claims["at_hash"] = accessTokenHash(server.algorithm, accessToken)
	return server.Sign("JWT", claims)
}

func accessTokenHash(algorithm jose.SignatureAlgorithm, accessToken string) string {
	var digest []byte
	switch algorithm {
	case jose.EdDSA:
		sum := sha512.Sum512([]byte(accessToken))
		digest = sum[:]
	default:
		sum := sha256.Sum256([]byte(accessToken))
		digest = sum[:]
	}
	return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
