package main

import "maps"

type signOutInput struct {
	IDToken            string `json:"idToken"`
	PostLogoutRedirect string `json:"postLogoutRedirect"`
	State              string `json:"state"`
}

type authorizationExpectation struct {
	AuthorizationQuery map[string]string `json:"authorizationQuery,omitempty"`
	EndSessionQuery    map[string]string `json:"endSessionQuery,omitempty"`
	Error              string            `json:"error,omitempty"`
}

type authorizationCase struct {
	Name                  string                   `json:"name"`
	ClaimSet              string                   `json:"claimSet"`
	AuthorizationEndpoint string                   `json:"authorizationEndpoint"`
	EndSessionEndpoint    string                   `json:"endSessionEndpoint"`
	Parameters            map[string]string        `json:"parameters,omitempty"`
	SignOut               signOutInput             `json:"signOut"`
	Expected              authorizationExpectation `json:"expected"`
}

const (
	errorReservedParameter = "reserved_parameter"

	exampleClientID       = "web"
	exampleRedirectURL    = "https://app.example.test/callback"
	exampleAuthorizeURL   = "https://idp.example.test/authorize"
	exampleEndSessionURL  = "https://idp.example.test/logout"
	examplePostLogoutURL  = "https://app.example.test/bye"
	exampleSignOutState   = "s-1"
	exampleSignOutIDToken = "header.payload.signature"
)

var reservedAuthorizationParameters = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge",
	"code_challenge_method", "prompt", "max_age", "acr_values", "request", "request_uri", "response_mode",
}

func authorizationCases() []authorizationCase {
	signOut := signOutInput{IDToken: exampleSignOutIDToken, PostLogoutRedirect: examplePostLogoutURL, State: exampleSignOutState}
	sdkQuery := func(extra map[string]string) map[string]string {
		query := map[string]string{"response_type": "code", "client_id": exampleClientID, "redirect_uri": exampleRedirectURL}
		maps.Copy(query, extra)
		return query
	}
	sdkSignOut := func(extra map[string]string) map[string]string {
		query := map[string]string{
			"client_id": exampleClientID, "id_token_hint": exampleSignOutIDToken,
			"post_logout_redirect_uri": examplePostLogoutURL, "state": exampleSignOutState,
		}
		maps.Copy(query, extra)
		return query
	}
	build := func(name, claimSet, authorize, endSession string, parameters map[string]string, expected authorizationExpectation) authorizationCase {
		return authorizationCase{
			Name: name, ClaimSet: claimSet, AuthorizationEndpoint: authorize, EndSessionEndpoint: endSession,
			Parameters: parameters, SignOut: signOut, Expected: expected,
		}
	}
	policy := map[string]string{"p": "b2c_1_signin"}
	extra := map[string]string{"login_hint": "ada@example.test", "resource": "https://api.example.test", "audience": "a b&c=d"}
	cases := []authorizationCase{
		build("endpoints_without_a_query", "standard", exampleAuthorizeURL, exampleEndSessionURL, nil,
			authorizationExpectation{AuthorizationQuery: sdkQuery(nil), EndSessionQuery: sdkSignOut(nil)}),
		build("endpoint_query_is_retained", "standard", exampleAuthorizeURL+"?p=b2c_1_signin", exampleEndSessionURL+"?p=b2c_1_signin", nil,
			authorizationExpectation{AuthorizationQuery: sdkQuery(policy), EndSessionQuery: sdkSignOut(policy)}),
		build("endpoint_query_is_retained_under_isis", "isis", exampleAuthorizeURL+"?p=b2c_1_signin", exampleEndSessionURL+"?p=b2c_1_signin", nil,
			authorizationExpectation{AuthorizationQuery: sdkQuery(policy), EndSessionQuery: sdkSignOut(policy)}),
		build("sdk_parameters_replace_the_same_name_in_the_endpoint_query", "standard", exampleAuthorizeURL+"?client_id=other&response_type=token", exampleEndSessionURL+"?client_id=other&state=old", nil,
			authorizationExpectation{AuthorizationQuery: sdkQuery(nil), EndSessionQuery: sdkSignOut(nil)}),
		build("extra_parameters_are_sent", "standard", exampleAuthorizeURL+"?p=b2c_1_signin", exampleEndSessionURL, extra,
			authorizationExpectation{AuthorizationQuery: sdkQuery(map[string]string{"p": "b2c_1_signin", "login_hint": "ada@example.test", "resource": "https://api.example.test", "audience": "a b&c=d"}), EndSessionQuery: sdkSignOut(nil)}),
		build("extra_parameters_are_sent_under_isis", "isis", exampleAuthorizeURL, exampleEndSessionURL, map[string]string{"login_hint": "ada@example.test"},
			authorizationExpectation{AuthorizationQuery: sdkQuery(map[string]string{"login_hint": "ada@example.test"}), EndSessionQuery: sdkSignOut(nil)}),
	}
	refused := authorizationExpectation{Error: errorReservedParameter}
	for _, name := range reservedAuthorizationParameters {
		cases = append(cases, build("reserved_parameter_"+name, "standard", exampleAuthorizeURL, exampleEndSessionURL, map[string]string{name: "x"}, refused))
	}
	return append(cases, build("empty_parameter_name", "standard", exampleAuthorizeURL, exampleEndSessionURL, map[string]string{"": "x"}, refused))
}
