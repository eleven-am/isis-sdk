package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
)

type refreshCase struct {
	Name            string `json:"name"`
	Profile         string `json:"profile"`
	ExpectedSubject string `json:"expectedSubject"`
	IDToken         string `json:"idToken,omitempty"`
	AccessToken     string `json:"accessToken,omitempty"`
	VerifyAt        int64  `json:"verifyAt"`
	Expected        string `json:"expected"`
}

const (
	refreshedAccessToken = "refreshed-access-token"
	signedInSubject      = "user-1"
)

var jsonNull = json.RawMessage("null")

func leftHalfHash(digest []byte) string {
	return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
}

func refreshCases(ring keyring) []refreshCase {
	home := profiles[profileKeycloak]
	isis := profiles[profileIsis]
	identity := func(audience any, overrides map[string]any) string {
		return mint(ring.rsa, "", tokenClaims(profileKeycloak, audience, overrides))
	}
	of := func(name, token, expected string) refreshCase {
		return refreshCase{Name: name, Profile: profileKeycloak, ExpectedSubject: signedInSubject, IDToken: token, VerifyAt: verifyAt, Expected: expected}
	}
	sha256Digest := sha256.Sum256([]byte(refreshedAccessToken))
	sha512Digest := sha512.Sum512([]byte(refreshedAccessToken))
	hashed := func(name, token, expected string) refreshCase {
		entry := of(name, token, expected)
		entry.AccessToken = refreshedAccessToken
		return entry
	}
	edwards := profiles[profileEdwards]
	edwardsHashed := hashed("matching_access_token_hash_under_eddsa", mint(ring.ed, "", tokenClaims(profileEdwards, edwards.Audience, map[string]any{"at_hash": leftHalfHash(sha512Digest[:])})), outcomeAccepted)
	edwardsHashed.Profile = profileEdwards
	return []refreshCase{
		of("no_id_token", "", outcomeAccepted),
		of("subject_match_without_id_token", "", outcomeAccepted),
		of("valid_id_token", identity(home.Audience, nil), outcomeAccepted),
		of("multiple_audiences_with_authorized_party", identity([]string{home.Audience, "other-app"}, map[string]any{"azp": home.Audience}), outcomeAccepted),
		{Name: "valid_isis_id_token", Profile: profileIsis, ExpectedSubject: signedInSubject, IDToken: mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{"sid": "session-1", "subject_type": "user"})), VerifyAt: verifyAt, Expected: outcomeAccepted},
		of("issued_at_the_edge_of_the_leeway", identity(home.Audience, map[string]any{"iat": verifyAt + leewaySeconds}), outcomeAccepted),
		of("issued_beyond_the_leeway", identity(home.Audience, map[string]any{"iat": verifyAt + leewaySeconds + 1}), errorNotYetValid),
		of("wrong_audience", identity("other-app", nil), errorWrongAudience),
		of("multiple_audiences_without_authorized_party", identity([]string{home.Audience, "other-app"}, nil), errorWrongAudience),
		of("foreign_authorized_party", identity(home.Audience, map[string]any{"azp": "other-app"}), errorWrongAudience),
		of("bad_signature", tamperSignature(identity(home.Audience, nil)), errorBadSignature),
		of("wrong_issuer", identity(home.Audience, map[string]any{"iss": "https://sso.example.test/realms/other"}), errorWrongIssuer),
		of("expired", identity(home.Audience, map[string]any{"iat": issuedAt - 3600, "exp": issuedAt - 100}), errorExpired),
		of("without_iat", identity(home.Audience, map[string]any{"iat": nil}), errorMalformed),
		of("subject_mismatch", identity(home.Audience, map[string]any{"sub": "user-2"}), errorSubjectMismatch),
		of("without_sub", identity(home.Audience, map[string]any{"sub": nil}), errorMalformed),
		of("empty_sub", identity(home.Audience, map[string]any{"sub": ""}), errorMalformed),
		of("null_authorized_party", identity(home.Audience, map[string]any{"azp": jsonNull}), outcomeAccepted),
		hashed("matching_access_token_hash", identity(home.Audience, map[string]any{"at_hash": leftHalfHash(sha256Digest[:])}), outcomeAccepted),
		edwardsHashed,
		hashed("mismatched_access_token_hash", identity(home.Audience, map[string]any{"at_hash": idTokenAccessHash}), errorMalformed),
		of("null_access_token_hash", identity(home.Audience, map[string]any{"at_hash": jsonNull}), outcomeAccepted),
	}
}
