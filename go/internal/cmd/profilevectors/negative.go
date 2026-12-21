package main

func negativeCases(ring keyring) []negativeCase {
	home := profiles[profileKeycloak]
	cloudflare := profiles[profileCloudflare]
	isis := profiles[profileIsis]
	isisAccess := map[string]any{"subject_type": "user"}
	homeAccess := func(overrides map[string]any) map[string]any {
		return tokenClaims(profileKeycloak, home.Audience, overrides)
	}
	return []negativeCase{
		negative(input("alg_none", profileKeycloak, surfaceAccess, mintUnsecured("JWT", homeAccess(nil))), errorDisallowedAlgorithm),
		negative(input("hs256", profileKeycloak, surfaceAccess, mintSymmetric("JWT", homeAccess(nil))), errorDisallowedAlgorithm),
		negative(input("es256_under_isis", profileIsis, surfaceAccess, mint(ring.ec, "at+jwt", tokenClaims(profileIsis, isis.Audience, isisAccess))), errorDisallowedAlgorithm),
		negative(input("wrong_typ_under_isis", profileIsis, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileIsis, isis.Audience, isisAccess))), errorWrongType),
		negative(input("access_token_as_isis_assertion", profileIsis, surfaceAssertion, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, isisAccess))), errorWrongType),
		negative(input("assertion_typ_under_cloudflare", profileCloudflare, surfaceAssertion, mint(ring.rsa, "at+jwt", tokenClaims(profileCloudflare, cloudflare.Audience, nil))), errorWrongType),
		negative(input("logout_typ_as_access", profileKeycloak, surfaceAccess, mint(ring.rsa, "logout+jwt", homeAccess(map[string]any{
			"sid": "session-1", "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		}))), errorWrongType),
		negative(input("id_token_as_access", profileKeycloak, surfaceAccess, mint(ring.rsa, "", homeAccess(map[string]any{"nonce": idTokenNonce, "sid": "session-1"}))), errorMalformed),
		negative(input("id_token_as_access_without_nonce", profileKeycloak, surfaceAccess, mint(ring.rsa, "", homeAccess(map[string]any{"at_hash": idTokenAccessHash, "sid": "session-1"}))), errorMalformed),
		negative(input("id_token_as_access_c_hash", profileKeycloak, surfaceAccess, mint(ring.rsa, "", homeAccess(map[string]any{"c_hash": idTokenCodeHash}))), errorMalformed),
		negative(input("missing_audience", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, nil, nil))), errorWrongAudience),
		negative(input("wrong_audience", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, "other-app", nil))), errorWrongAudience),
		negative(input("audience_list_without_match", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, []string{"a", "b"}, nil))), errorWrongAudience),
		negative(input("wrong_issuer", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"iss": "https://sso.example.test/realms/other"}))), errorWrongIssuer),
		negative(input("expired", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"iat": issuedAt - 3600, "exp": issuedAt - 100}))), errorExpired),
		negative(input("not_yet_valid", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"nbf": verifyAt + 60}))), errorNotYetValid),
		negative(input("missing_exp", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"exp": nil}))), errorMalformed),
		negative(input("missing_iat", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"iat": nil}))), errorMalformed),
		negative(input("missing_subject", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"sub": nil}))), errorMalformed),
		negative(input("isis_missing_subject_type", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, nil))), errorMalformed),
		negative(input("tampered_signature", profileKeycloak, surfaceAccess, tamperSignature(mint(ring.rsa, "JWT", homeAccess(nil)))), errorBadSignature),
		negative(input("groups_wrong_type", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"realm_access": map[string]any{"roles": "admin"}}))), errorMalformed),
		negative(input("groups_path_through_scalar", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"realm_access": "admin"}))), errorMalformed),
		negative(input("scp_array_with_null_member", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"scp": []any{"read", nil}}))), errorMalformed),
		negative(identityInput("isis_id_token_with_empty_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "sid": "", "subject_type": "user",
		}))), errorMalformed),
		negative(identityInput("isis_id_token_without_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "subject_type": "user",
		}))), errorMalformed),
		negative(identityInput("id_token_wrong_nonce", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{"nonce": "another-nonce"}))), errorMalformed),
	}
}
