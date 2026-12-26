package main

func positiveCases(ring keyring) []positiveCase {
	home := profiles[profileKeycloak]
	pomerium := profiles[profilePomerium]
	cloudflare := profiles[profileCloudflare]
	edwards := profiles[profileEdwards]
	isis := profiles[profileIsis]
	authentik := profiles[profileAuthentik]
	discovered := profiles[profileDiscovered]
	silent := profiles[profileSilent]
	person := &personJSON{
		Email: "ada@example.test", EmailVerified: true, Name: "Ada Lovelace",
		GivenName: "Ada", FamilyName: "Lovelace", Picture: "https://img.example.test/ada.png",
	}
	return []positiveCase{
		positive(
			input("scope_claim_space_delimited", profileKeycloak, surfaceAccess, mint(ring.rsa, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{"scope": "read write", "client_id": "web"}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"read", "write"}; caller.ClientID = "web" }),
		),
		positive(
			input("scp_array", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{"scp": []string{"read", "write"}}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"read", "write"} }),
		),
		positive(
			input("scp_space_delimited_string", profileKeycloak, surfaceAccess, mint(ring.ec, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{"scp": "read write"}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"read", "write"} }),
		),
		positive(
			input("scope_wins_over_scp", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{"scope": "first", "scp": []string{"second"}}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"first"} }),
		),
		positive(
			input("scp_array_members_kept_verbatim", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{"scp": []string{"read write", "admin"}}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"read write", "admin"} }),
		),
		positive(
			input("generic_typ_as_application_media_type", profileKeycloak, surfaceAccess, mint(ring.rsa, "application/jwt", tokenClaims(profileKeycloak, home.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("generic_typ_in_lower_case", profileKeycloak, surfaceAccess, mint(ring.ec, "jwt", tokenClaims(profileKeycloak, home.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("access_token_typ_as_application_media_type", profileEdwards, surfaceAccess, mint(ring.ed, "application/AT+JWT", tokenClaims(profileEdwards, edwards.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("audience_list", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, []string{"other-app", home.Audience}, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("realm_access_roles", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"realm_access": map[string]any{"roles": []string{"admin", "user"}},
				"groups":       []string{"ignored"},
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { statedGroups("admin", "user")(caller) }),
		),
		positive(
			input("person_actor_and_timing_claims", profileKeycloak, surfaceAccess, mint(ring.ec, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"email": "ada@example.test", "email_verified": true, "name": "Ada Lovelace",
				"given_name": "Ada", "family_name": "Lovelace", "picture": "https://img.example.test/ada.png",
				"act": map[string]any{"sub": "agent-7"}, "jti": "token-1", "auth_time": 1797767700, "acr": "urn:mfa",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) {
				caller.Person = person
				caller.Actor = "agent-7"
				caller.TokenID = "token-1"
				caller.AuthTime = 1797767700
				caller.ACR = "urn:mfa"
			}),
		),
		positive(
			input("standard_ignores_isis_only_claims", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"subject_type": "service", "credential": "user_key", "service_name": "Billing", "service_slug": "billing", "owner_id": "owner-1",
			}))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("service_when_subject_is_client", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"sub": "svc-1", "client_id": "svc-1", "scope": "jobs.run",
			}))),
			callerJSON{
				Subject: "svc-1", Kind: "service", Credential: "oauth", ClientID: "svc-1",
				Scopes: []string{"jobs.run"}, Groups: []string{}, Service: &serviceJSON{}, Expires: expires,
			},
		),
		positiveSignIn(
			identityInput("id_token_without_sid", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"nonce": idTokenNonce, "email": "ada@example.test", "email_verified": false,
			}))),
			standardUser("user-1", "session", func(caller *callerJSON) { caller.Person = &personJSON{Email: "ada@example.test"} }),
			"",
		),
		positiveSignIn(
			identityInput("id_token_with_sid", profileKeycloak, mint(ring.ec, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"nonce": idTokenNonce, "sid": "session-1",
			}))),
			standardUser("user-1", "session", nil),
			"session-1",
		),
		positive(
			input("pomerium_es256_assertion", profilePomerium, surfaceAssertion, mint(ring.ec, "", tokenClaims(profilePomerium, pomerium.Audience, map[string]any{
				"email": "ada@example.test", "groups": []string{"eng", "ops"},
			}))),
			standardUser("user-1", "session", func(caller *callerJSON) {
				caller.Person = &personJSON{Email: "ada@example.test"}
				statedGroups("eng", "ops")(caller)
			}),
		),
		positive(
			input("cloudflare_rs256_assertion_with_audience_tags", profileCloudflare, surfaceAssertion, mint(ring.rsa, "JWT", tokenClaims(profileCloudflare, []string{cloudflare.Audience}, map[string]any{
				"email": "ada@example.test", "type": "app",
			}))),
			standardUser("user-1", "session", func(caller *callerJSON) { caller.Person = &personJSON{Email: "ada@example.test"} }),
		),
		positive(
			input("eddsa_access_token", profileEdwards, surfaceAccess, mint(ring.ed, "at+jwt", tokenClaims(profileEdwards, edwards.Audience, map[string]any{
				"scope": "orders.read", "groups": []string{"buyers"},
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) {
				caller.Scopes = []string{"orders.read"}
				statedGroups("buyers")(caller)
			}),
		),
		positive(
			input("isis_access_token_user", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"subject_type": "user", "client_id": "client-123", "scope": "hermes.read hermes.agent", "groups": []string{"family"},
				"email": "ada@example.test", "email_verified": true, "act": map[string]any{"sub": "agent-7"},
				"jti": "token-1", "auth_time": 1797767700, "acr": "phr",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) {
				caller.ClientID = "client-123"
				caller.Scopes = []string{"hermes.read", "hermes.agent"}
				statedGroups("family")(caller)
				caller.Person = &personJSON{Email: "ada@example.test", EmailVerified: true}
				caller.Actor = "agent-7"
				caller.TokenID = "token-1"
				caller.AuthTime = 1797767700
				caller.ACR = "phr"
			}),
		),
		positive(
			input("isis_assertion_service", profileIsis, surfaceAssertion, mint(ring.rsa, "isis-assertion+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"htm": "GET", "htu": isis.Audience + "/", "jti": "assertion-1",
				"sub": "service-1", "subject_type": "service", "credential": "user_key",
				"service_name": "Billing", "service_slug": "billing", "owner_id": "owner-1",
			}))),
			callerJSON{
				Subject: "service-1", Kind: "service", Credential: "user_key", TokenID: "assertion-1",
				Scopes: []string{}, Groups: []string{}, Service: &serviceJSON{Name: "Billing", Slug: "billing", OwnerID: "owner-1"}, Expires: expires,
			},
		),
		positiveSignIn(
			identityInput("isis_id_token_with_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"nonce": idTokenNonce, "sid": "session-1", "subject_type": "user", "acr": "phr", "amr": []string{"pwd", "otp", "pop", "mfa"},
			}))),
			standardUser("user-1", "session", func(caller *callerJSON) {
				caller.ACR = "phr"
				caller.AMR = []string{"pwd", "otp", "pop", "mfa"}
			}),
			"session-1",
		),
		positive(
			input("authentik_access_token_with_trailing_slash_issuer", profileAuthentik, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileAuthentik, authentik.Audience, map[string]any{
				"scope": "openid", "groups": []string{"admins"},
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) {
				caller.Scopes = []string{"openid"}
				statedGroups("admins")(caller)
			}),
		),
		positiveSignIn(
			identityInput("authentik_id_token_with_trailing_slash_issuer", profileAuthentik, mint(ring.rsa, "", tokenClaims(profileAuthentik, authentik.Audience, map[string]any{
				"nonce": idTokenNonce, "sid": "session-1",
			}))),
			standardUser("user-1", "session", nil),
			"session-1",
		),
		positive(
			input("standard_access_email_verified_string_true", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"email": "ada@example.test", "email_verified": "true",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) {
				caller.Person = &personJSON{Email: "ada@example.test", EmailVerified: true}
			}),
		),
		positive(
			input("standard_access_email_verified_string_false", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"email": "ada@example.test", "email_verified": "false",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Person = &personJSON{Email: "ada@example.test"} }),
		),
		positive(
			input("standard_access_scope_list", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"scope": []string{"read", "write"},
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Scopes = []string{"read", "write"} }),
		),
		positive(
			input("isis_service_access_with_auth_time", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"sub": "service-1", "subject_type": "service", "client_id": "svc_service-1", "groups": []string{},
				"auth_time": 1797767700, "acr": "phr",
			}))),
			callerJSON{
				Subject: "service-1", Kind: "service", Credential: "oauth", ClientID: "svc_service-1",
				Scopes: []string{}, Groups: []string{}, GroupsStated: true, Service: &serviceJSON{}, Expires: expires, AuthTime: 1797767700, ACR: "phr",
			},
		),
		positive(
			input("generic_typ_access_token_derived_from_an_id_token", profileAuthentik, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileAuthentik, authentik.Audience, map[string]any{
				"nonce": idTokenNonce, "at_hash": idTokenAccessHash,
			}))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("at_jwt_typ_under_a_list_with_both_types", profileAuthentik, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileAuthentik, authentik.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("algorithm_advertised_by_discovery_es256", profileDiscovered, surfaceAccess, mint(ring.ec, "at+jwt", tokenClaims(profileDiscovered, discovered.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("algorithm_advertised_by_discovery_eddsa", profileDiscovered, surfaceAccess, mint(ring.ed, "at+jwt", tokenClaims(profileDiscovered, discovered.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positiveSignIn(
			identityInput("id_token_with_an_algorithm_advertised_by_discovery", profileDiscovered, mint(ring.ec, "", tokenClaims(profileDiscovered, discovered.Audience, map[string]any{
				"nonce": idTokenNonce,
			}))),
			standardUser("user-1", "session", nil),
			"",
		),
		positive(
			input("rs256_when_discovery_lists_no_algorithm", profileSilent, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileSilent, silent.Audience, nil))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("display_name_from_preferred_username", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"preferred_username": "ada",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Person = &personJSON{Name: "ada"} }),
		),
		positive(
			input("name_wins_over_preferred_username", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"name": "Ada Lovelace", "preferred_username": "ada",
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Person = &personJSON{Name: "Ada Lovelace"} }),
		),
		positiveSignIn(
			identityInput("id_token_display_name_from_preferred_username", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"nonce": idTokenNonce, "preferred_username": "ada",
			}))),
			standardUser("user-1", "session", func(caller *callerJSON) { caller.Person = &personJSON{Name: "ada"} }),
			"",
		),
		positive(
			input("isis_ignores_preferred_username", profileIsis, surfaceAccess, mint(ring.rsa, "at+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"subject_type": "user", "preferred_username": "ada",
			}))),
			standardUser("user-1", "oauth", nil),
		),
		positive(
			input("groups_as_a_single_string", profileKeycloak, surfaceAccess, mint(ring.rsa, "JWT", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"realm_access": map[string]any{"roles": "admin"},
			}))),
			standardUser("user-1", "oauth", func(caller *callerJSON) { statedGroups("admin")(caller) }),
		),
		positiveSignIn(
			identityInput("id_token_multiple_audiences_with_authorized_party", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, []string{home.Audience, "other-app"}, map[string]any{
				"nonce": idTokenNonce, "azp": home.Audience,
			}))),
			standardUser("user-1", "session", nil),
			"",
		),
		positiveSignIn(
			identityInput("id_token_issued_at_the_edge_of_the_leeway", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"nonce": idTokenNonce, "iat": verifyAt + leewaySeconds,
			}))),
			standardUser("user-1", "session", nil),
			"",
		),
		positiveSignIn(
			identityInput("id_token_with_a_null_authorized_party", profileKeycloak, mint(ring.rsa, "", tokenClaims(profileKeycloak, home.Audience, map[string]any{
				"nonce": idTokenNonce, "azp": jsonNull,
			}))),
			standardUser("user-1", "session", nil),
			"",
		),
	}
}
