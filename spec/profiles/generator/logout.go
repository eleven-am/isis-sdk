package main

type logoutCase struct {
	Name     string `json:"name"`
	Profile  string `json:"profile"`
	Token    string `json:"token"`
	VerifyAt int64  `json:"verifyAt"`
	Expected string `json:"expected"`
}

const backChannelEvent = "http://schemas.openid.net/event/backchannel-logout"

func logoutCases(ring keyring) []logoutCase {
	token := func(profile, tokenType string) string {
		return mint(ring.rsa, tokenType, tokenClaims(profile, profiles[profile].Audience, map[string]any{
			"sid": "session-1", "jti": "logout-1", "events": map[string]any{backChannelEvent: map[string]any{}},
		}))
	}
	of := func(name, profile, token, expected string) logoutCase {
		return logoutCase{Name: name, Profile: profile, Token: token, VerifyAt: verifyAt, Expected: expected}
	}
	identity := mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, profiles[profileKeycloak].Audience, map[string]any{
		"sid": "session-1", "jti": "identity-1", "nonce": idTokenNonce,
	}))
	return []logoutCase{
		of("standard_logout_jwt", profileKeycloak, token(profileKeycloak, "logout+jwt"), outcomeAccepted),
		of("standard_logout_jwt_as_media_type", profileKeycloak, token(profileKeycloak, "application/logout+jwt"), outcomeAccepted),
		of("standard_generic_jwt", profileKeycloak, token(profileKeycloak, "JWT"), outcomeAccepted),
		of("standard_generic_jwt_as_media_type", profileKeycloak, token(profileKeycloak, "application/jwt"), outcomeAccepted),
		of("standard_without_typ", profileKeycloak, token(profileKeycloak, ""), outcomeAccepted),
		of("standard_access_token_typ", profileKeycloak, token(profileKeycloak, "at+jwt"), errorWrongType),
		of("standard_identity_token_is_not_a_logout_token", profileKeycloak, identity, errorMalformed),
		of("isis_logout_jwt", profileIsis, token(profileIsis, "logout+jwt"), outcomeAccepted),
		of("isis_generic_jwt", profileIsis, token(profileIsis, "JWT"), errorWrongType),
		of("isis_without_typ", profileIsis, token(profileIsis, ""), errorWrongType),
	}
}
