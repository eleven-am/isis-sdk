package main

type clientAuthCase struct {
	Name          string   `json:"name"`
	ClaimSet      string   `json:"claimSet"`
	Token         []string `json:"tokenEndpointAuthMethods,omitempty"`
	Introspection []string `json:"introspectionEndpointAuthMethods,omitempty"`
	Endpoint      string   `json:"endpoint"`
	Expected      string   `json:"expected"`

	ClientAssertionAudience string `json:"clientAssertionAudience,omitempty"`
	ExpectedAudience        string `json:"expectedAudience,omitempty"`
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
	methodKey   = "private_key_jwt"

	exampleIssuer           = "https://idp.example.test"
	exampleTokenURL         = "https://idp.example.test/token"
	exampleIntrospectionURL = "https://idp.example.test/introspect"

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
		{Name: "basic_when_nothing_is_advertised", ClaimSet: "standard", Endpoint: endpointToken, Expected: methodBasic},
		{Name: "basic_when_both_are_advertised", ClaimSet: "standard", Token: both, Endpoint: endpointToken, Expected: methodBasic},
		{Name: "basic_when_only_basic_is_advertised", ClaimSet: "standard", Token: basic, Endpoint: endpointToken, Expected: methodBasic},
		{Name: "post_when_only_post_is_advertised", ClaimSet: "standard", Token: post, Endpoint: endpointToken, Expected: methodPost},
		{Name: "basic_when_neither_is_advertised", ClaimSet: "standard", Token: []string{"private_key_jwt"}, Endpoint: endpointToken, Expected: methodBasic},
		{Name: "isis_always_uses_basic", ClaimSet: "isis", Token: post, Endpoint: endpointToken, Expected: methodBasic},
		{Name: "introspection_follows_the_token_list", ClaimSet: "standard", Token: post, Endpoint: endpointIntrospection, Expected: methodPost},
		{Name: "introspection_list_wins", ClaimSet: "standard", Token: basic, Introspection: post, Endpoint: endpointIntrospection, Expected: methodPost},
		{Name: "introspection_under_isis_uses_basic", ClaimSet: "isis", Token: post, Introspection: post, Endpoint: endpointIntrospection, Expected: methodBasic},
		keyCase("private_key_audience_is_the_issuer_by_default", "standard", "", endpointToken, exampleIssuer),
		keyCase("private_key_audience_set_to_issuer", "standard", assertionAudienceIssuer, endpointToken, exampleIssuer),
		keyCase("private_key_audience_set_to_the_token_endpoint", "standard", assertionAudienceEndpoint, endpointToken, exampleTokenURL),
		keyCase("private_key_audience_at_introspection_is_the_issuer_by_default", "standard", "", endpointIntrospection, exampleIssuer),
		keyCase("private_key_audience_set_to_the_introspection_endpoint", "standard", assertionAudienceEndpoint, endpointIntrospection, exampleIntrospectionURL),
		keyCase("private_key_audience_under_isis_is_the_issuer", "isis", "", endpointToken, exampleIssuer),
		keyCase("private_key_audience_at_introspection_under_isis_is_the_issuer", "isis", "", endpointIntrospection, exampleIssuer),
	}
}

func keyCase(name, claimSet, setting, endpoint, audience string) clientAuthCase {
	return clientAuthCase{
		Name: name, ClaimSet: claimSet, Token: []string{methodKey}, Endpoint: endpoint, Expected: methodKey,
		ClientAssertionAudience: setting, ExpectedAudience: audience,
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
