package main

type clientAuthCase struct {
	Name          string   `json:"name"`
	ClaimSet      string   `json:"claimSet"`
	Token         []string `json:"tokenEndpointAuthMethods,omitempty"`
	Introspection []string `json:"introspectionEndpointAuthMethods,omitempty"`
	Endpoint      string   `json:"endpoint"`
	Expected      string   `json:"expected"`
}

type discoveryCase struct {
	Name     string   `json:"name"`
	ClaimSet string   `json:"claimSet"`
	Issuer   string   `json:"issuer"`
	OpenID   int      `json:"openidStatus"`
	OAuth    int      `json:"oauthStatus"`
	Document string   `json:"documentIssuer"`
	Requests []string `json:"requests"`
	Outcome  string   `json:"outcome"`
	SignIn   bool     `json:"signIn"`
}

const (
	methodBasic = "client_secret_basic"
	methodPost  = "client_secret_post"

	endpointToken         = "token"
	endpointIntrospection = "introspection"

	outcomeDiscovered = "discovered"
	outcomeFailed     = "failed"
	outcomeMismatch   = "issuer_mismatch"
)

func clientAuthCases() []clientAuthCase {
	post := []string{methodPost}
	basic := []string{methodBasic}
	both := []string{methodPost, methodBasic}
	return []clientAuthCase{
		{"basic_when_nothing_is_advertised", "standard", nil, nil, endpointToken, methodBasic},
		{"basic_when_both_are_advertised", "standard", both, nil, endpointToken, methodBasic},
		{"basic_when_only_basic_is_advertised", "standard", basic, nil, endpointToken, methodBasic},
		{"post_when_only_post_is_advertised", "standard", post, nil, endpointToken, methodPost},
		{"basic_when_neither_is_advertised", "standard", []string{"private_key_jwt"}, nil, endpointToken, methodBasic},
		{"isis_always_uses_basic", "isis", post, nil, endpointToken, methodBasic},
		{"introspection_follows_the_token_list", "standard", post, nil, endpointIntrospection, methodPost},
		{"introspection_list_wins", "standard", basic, post, endpointIntrospection, methodPost},
		{"introspection_under_isis_uses_basic", "isis", post, post, endpointIntrospection, methodBasic},
	}
}

type configurationCase struct {
	Name             string   `json:"name"`
	AccessTokenTypes []string `json:"accessTokenTypes"`
	Outcome          string   `json:"outcome"`
}

const (
	outcomeAccepted = "accepted"
	outcomeRefused  = "refused"
)

func configurationCases() []configurationCase {
	return []configurationCase{
		{"listed_types_are_accepted", []string{"at+jwt", "JWT"}, outcomeAccepted},
		{"an_empty_list_is_refused", []string{}, outcomeRefused},
		{"an_empty_type_is_refused", []string{""}, outcomeRefused},
		{"a_space_only_type_is_refused", []string{" "}, outcomeRefused},
		{"a_whitespace_only_type_is_refused", []string{"at+jwt", "\t\r\n"}, outcomeRefused},
	}
}

func discoveryCases() []discoveryCase {
	const (
		host        = "https://idp.example.test"
		tenant      = "https://idp.example.test/tenant/"
		hostOpenID  = "https://idp.example.test/.well-known/openid-configuration"
		hostOAuth   = "https://idp.example.test/.well-known/oauth-authorization-server"
		tenantOIDC  = "https://idp.example.test/tenant/.well-known/openid-configuration"
		tenantOAuth = "https://idp.example.test/.well-known/oauth-authorization-server/tenant"
	)
	return []discoveryCase{
		{"openid_configuration_is_preferred", "standard", host, 200, 200, host, []string{hostOpenID}, outcomeDiscovered, true},
		{"oauth_metadata_when_openid_is_not_found", "standard", host, 404, 200, host, []string{hostOpenID, hostOAuth}, outcomeDiscovered, false},
		{"oauth_metadata_path_insertion", "standard", tenant, 404, 200, tenant, []string{tenantOIDC, tenantOAuth}, outcomeDiscovered, false},
		{"oauth_metadata_for_another_issuer", "standard", tenant, 404, 200, host, []string{tenantOIDC, tenantOAuth}, outcomeMismatch, false},
		{"neither_document_is_found", "standard", host, 404, 404, host, []string{hostOpenID, hostOAuth}, outcomeFailed, false},
		{"no_fallback_on_a_server_error", "standard", host, 500, 200, host, []string{hostOpenID}, outcomeFailed, false},
		{"isis_uses_openid_configuration_only", "isis", host, 404, 200, host, []string{hostOpenID}, outcomeFailed, false},
	}
}
