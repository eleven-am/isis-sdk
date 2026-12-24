package main

func negativeCases(ring keyring) []negativeCase {
	home := profiles[profileKeycloak]
	cloudflare := profiles[profileCloudflare]
	isis := profiles[profileIsis]
	authentik := profiles[profileAuthentik]
	edwards := profiles[profileEdwards]
	discovered := profiles[profileDiscovered]
	silent := profiles[profileSilent]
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
		negative(input("id_token_as_access", profileEdwards, surfaceAccess, mint(ring.ed, "", tokenClaims(profileEdwards, edwards.Audience, map[string]any{"nonce": idTokenNonce, "sid": "session-1"}))), errorWrongType),
		negative(input("access_token_with_nonce_under_at_jwt_only", profileEdwards, surfaceAccess, mint(ring.ed, "at+jwt", tokenClaims(profileEdwards, edwards.Audience, map[string]any{"nonce": idTokenNonce}))), errorMalformed),
		negative(input("access_token_with_at_hash_under_at_jwt_only", profileEdwards, surfaceAccess, mint(ring.ed, "at+jwt", tokenClaims(profileEdwards, edwards.Audience, map[string]any{"at_hash": idTokenAccessHash}))), errorMalformed),
		negative(input("access_token_with_c_hash_under_at_jwt_only", profileEdwards, surfaceAccess, mint(ring.ed, "at+jwt", tokenClaims(profileEdwards, edwards.Audience, map[string]any{"c_hash": idTokenCodeHash}))), errorMalformed),
		negative(input("generic_typ_under_at_jwt_only", profileEdwards, surfaceAccess, mint(ring.ed, "JWT", tokenClaims(profileEdwards, edwards.Audience, nil))), errorWrongType),
		negative(input("at_jwt_typ_under_generic_only", profileKeycloak, surfaceAccess, mint(ring.rsa, "at+jwt", homeAccess(nil))), errorWrongType),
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
		negative(input("groups_wrong_type", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"realm_access": map[string]any{"roles": 7}}))), errorMalformed),
		negative(input("groups_path_through_scalar", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"realm_access": "admin"}))), errorMalformed),
		negative(input("scp_array_with_null_member", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{"scp": []any{"read", nil}}))), errorMalformed),
		negative(identityInput("isis_id_token_with_amr_null_member", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "sid": "session-1", "subject_type": "user", "amr": []any{"pwd", nil},
		}))), errorMalformed),
		negative(identityInput("isis_id_token_with_amr_non_string_member", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "sid": "session-1", "subject_type": "user", "amr": []any{"pwd", 1},
		}))), errorMalformed),
		negative(identityInput("isis_id_token_with_non_array_amr", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "sid": "session-1", "subject_type": "user", "amr": "pwd",
		}))), errorMalformed),
		negative(identityInput("isis_id_token_with_empty_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "sid": "", "subject_type": "user",
		}))), errorMalformed),
		negative(identityInput("isis_id_token_without_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"nonce": idTokenNonce, "subject_type": "user",
		}))), errorMalformed),
		negative(identityInput("id_token_wrong_nonce", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{"nonce": "another-nonce"}))), errorMalformed),
		negative(stepUpInput("id_token_non_string_acr_with_requested_acr", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{"nonce": idTokenNonce, "acr": 2})), "phr"), errorMalformed),
		negative(input("isis_access_cnf_x5t_without_jkt", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"subject_type": "user", "cnf": map[string]any{"x5t#S256": certificateThumbprint},
		}))), errorMalformed),
		negative(input("standard_access_cnf_x5t_without_jkt", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{
			"cnf": map[string]any{"x5t#S256": certificateThumbprint},
		}))), errorMalformed),
		negative(input("isis_access_cnf_empty_jkt", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"subject_type": "user", "cnf": map[string]any{"jkt": ""},
		}))), errorMalformed),
		negative(input("authentik_access_iss_without_slash", profileAuthentik, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileAuthentik, authentik.Audience, map[string]any{
			"iss": "https://authentik.example.test/application/o/app",
		}))), errorWrongIssuer),
		negative(input("standard_access_email_verified_number", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", homeAccess(map[string]any{
			"email": "ada@example.test", "email_verified": 1,
		}))), errorMalformed),
		negative(input("isis_access_scope_list", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"subject_type": "user", "scope": []string{"read", "write"},
		}))), errorMalformed),
		negative(input("isis_access_groups_string", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
			"subject_type": "user", "groups": "admins",
		}))), errorMalformed),
		negative(input("symmetric_alg_advertised_by_discovery", profileDiscovered, surfaceAccess, mintSymmetric("at+jwt", tokenClaims(profileDiscovered, discovered.Audience, nil))), errorDisallowedAlgorithm),
		negative(input("unsecured_alg_advertised_by_discovery", profileDiscovered, surfaceAccess, mintUnsecured("at+jwt", tokenClaims(profileDiscovered, discovered.Audience, nil))), errorDisallowedAlgorithm),
		negative(input("alg_not_advertised_by_discovery", profileDiscovered, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileDiscovered, discovered.Audience, nil))), errorDisallowedAlgorithm),
		negative(input("es256_when_discovery_lists_no_algorithm", profileSilent, surfaceAccess, mint(ring.ec, "at+jwt", tokenClaims(profileSilent, silent.Audience, nil))), errorDisallowedAlgorithm),
		negative(identityInput("id_token_multiple_audiences_without_authorized_party", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, []string{home.Audience, "other-app"}, map[string]any{
			"nonce": idTokenNonce,
		}))), errorWrongAudience),
		negative(identityInput("id_token_multiple_audiences_with_foreign_authorized_party", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, []string{home.Audience, "other-app"}, map[string]any{
			"nonce": idTokenNonce, "azp": "other-app",
		}))), errorWrongAudience),
		negative(identityInput("id_token_single_audience_with_foreign_authorized_party", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "azp": "other-app",
		}))), errorWrongAudience),
		negative(identityInput("id_token_without_iat", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "iat": nil,
		}))), errorMalformed),
		negative(identityInput("id_token_issued_beyond_the_leeway", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "iat": verifyAt + leewaySeconds + 1,
		}))), errorNotYetValid),
		negative(identityInput("id_token_without_sub", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "sub": nil,
		}))), errorMalformed),
		negative(identityInput("id_token_mismatched_access_token_hash", profileKeycloak, mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "at_hash": idTokenCodeHash,
		}))), errorMalformed),
		negative(identityInput("id_token_bad_signature_with_foreign_authorized_party", profileKeycloak, tamperSignature(mint(ring.rsa, "", homeAccess(map[string]any{
			"nonce": idTokenNonce, "azp": "other-app",
		})))), errorBadSignature),
	}
}
