package main

func positiveCases(ring keyring) []positiveCase {
	home := profiles[profileKeycloak]
	pomerium := profiles[profilePomerium]
	cloudflare := profiles[profileCloudflare]
	edwards := profiles[profileEdwards]
	isis := profiles[profileIsis]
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
			standardUser("user-1", "oauth", func(caller *callerJSON) { caller.Groups = []string{"admin", "user"} }),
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
				caller.Groups = []string{"eng", "ops"}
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
				caller.Groups = []string{"buyers"}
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
				caller.Groups = []string{"family"}
				caller.Person = &personJSON{Email: "ada@example.test", EmailVerified: true}
				caller.Actor = "agent-7"
				caller.TokenID = "token-1"
				caller.AuthTime = 1797767700
				caller.ACR = "phr"
			}),
		),
		positive(
			input("isis_assertion_service", profileIsis, surfaceAssertion, mint(ring.rsa, "isis-assertion+jwt", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"sub": "service-1", "subject_type": "service", "credential": "user_key",
				"service_name": "Billing", "service_slug": "billing", "owner_id": "owner-1",
			}))),
			callerJSON{
				Subject: "service-1", Kind: "service", Credential: "user_key",
				Scopes: []string{}, Groups: []string{}, Service: &serviceJSON{Name: "Billing", Slug: "billing", OwnerID: "owner-1"}, Expires: expires,
			},
		),
		positiveSignIn(
			identityInput("isis_id_token_with_sid", profileIsis, mint(ring.rsa, "", tokenClaims(profileIsis, isis.Audience, map[string]any{
				"nonce": idTokenNonce, "sid": "session-1", "subject_type": "user",
			}))),
			standardUser("user-1", "session", nil),
			"session-1",
		),
	}
}
