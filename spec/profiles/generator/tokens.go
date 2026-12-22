package main

import "maps"

type tokenResponseCase struct {
	Name      string  `json:"name"`
	TokenType *string `json:"tokenType,omitempty"`
	Expected  string  `json:"expected"`

	Normalised string `json:"normalised,omitempty"`
}

type tokenRequestExpectation struct {
	Form  map[string]string `json:"form,omitempty"`
	Error string            `json:"error,omitempty"`
}

type tokenRequestCase struct {
	Name            string                  `json:"name"`
	ClaimSet        string                  `json:"claimSet"`
	Grant           string                  `json:"grant"`
	Resource        string                  `json:"resource"`
	Scopes          []string                `json:"scopes,omitempty"`
	OmitResource    bool                    `json:"omitResource"`
	TokenParameters map[string]string       `json:"tokenParameters,omitempty"`
	Expected        tokenRequestExpectation `json:"expected"`
}

const (
	outcomeInvalidResponse = "invalid_response"
	errorConfiguration     = "configuration_error"

	grantClientCredentials = "client_credentials"
	grantTokenExchange     = "token_exchange"

	exampleResource     = "https://api.example.test"
	exampleSubjectToken = "subject-token-1"
)

var reservedTokenParameters = []string{
	"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "scope", "resource",
	"code", "code_verifier", "redirect_uri", "refresh_token", "subject_token", "subject_token_type",
	"requested_token_type", "actor_token", "actor_token_type",
}

func tokenResponseCases() []tokenResponseCase {
	of := func(name, tokenType, expected string) tokenResponseCase {
		return tokenResponseCase{Name: name, TokenType: &tokenType, Expected: expected}
	}
	accepted := func(name, tokenType, normalised string) tokenResponseCase {
		entry := of(name, tokenType, outcomeAccepted)
		entry.Normalised = normalised
		return entry
	}
	return []tokenResponseCase{
		accepted("bearer", "Bearer", "Bearer"),
		accepted("bearer_in_lower_case", "bearer", "Bearer"),
		accepted("bearer_in_upper_case", "BEARER", "Bearer"),
		accepted("dpop", "DPoP", "DPoP"),
		accepted("dpop_in_lower_case", "dpop", "DPoP"),
		of("mac", "mac", outcomeInvalidResponse),
		of("not_applicable", "N_A", outcomeInvalidResponse),
		of("empty_token_type", "", outcomeInvalidResponse),
		{Name: "missing_token_type", Expected: outcomeInvalidResponse},
	}
}

func tokenRequestCases() []tokenRequestCase {
	credentials := func(extra map[string]string) tokenRequestExpectation {
		form := map[string]string{"grant_type": "client_credentials"}
		maps.Copy(form, extra)
		return tokenRequestExpectation{Form: form}
	}
	exchange := func(extra map[string]string) tokenRequestExpectation {
		form := map[string]string{
			"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
			"subject_token":        exampleSubjectToken,
			"subject_token_type":   "urn:ietf:params:oauth:token-type:access_token",
			"requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
		}
		maps.Copy(form, extra)
		return tokenRequestExpectation{Form: form}
	}
	audience := map[string]string{"audience": "orders"}
	refused := tokenRequestExpectation{Error: errorConfiguration}
	cases := []tokenRequestCase{
		{Name: "resource_is_sent", ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, Expected: credentials(map[string]string{"resource": exampleResource})},
		{Name: "resource_is_sent_under_isis", ClaimSet: "isis", Grant: grantClientCredentials, Resource: exampleResource, Scopes: []string{"read", "write"}, Expected: credentials(map[string]string{"resource": exampleResource, "scope": "read write"})},
		{Name: "empty_resource_is_not_sent", ClaimSet: "standard", Grant: grantClientCredentials, Expected: credentials(nil)},
		{Name: "resource_is_omitted", ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, Scopes: []string{"api://orders/.default"}, OmitResource: true, Expected: credentials(map[string]string{"scope": "api://orders/.default"})},
		{Name: "token_parameters_are_added", ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, TokenParameters: audience, Expected: credentials(map[string]string{"resource": exampleResource, "audience": "orders"})},
		{Name: "token_parameters_without_a_resource", ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, OmitResource: true, TokenParameters: audience, Expected: credentials(audience)},
		{Name: "exchange_resource_is_sent", ClaimSet: "standard", Grant: grantTokenExchange, Resource: exampleResource, Expected: exchange(map[string]string{"resource": exampleResource})},
		{Name: "exchange_resource_is_sent_under_isis", ClaimSet: "isis", Grant: grantTokenExchange, Resource: exampleResource, Expected: exchange(map[string]string{"resource": exampleResource})},
		{Name: "exchange_empty_resource_is_not_sent", ClaimSet: "standard", Grant: grantTokenExchange, Expected: exchange(nil)},
		{Name: "exchange_with_token_parameters_and_no_resource", ClaimSet: "standard", Grant: grantTokenExchange, Resource: exampleResource, OmitResource: true, TokenParameters: audience, Expected: exchange(audience)},
		{Name: "isis_refuses_omit_resource", ClaimSet: "isis", Grant: grantClientCredentials, Resource: exampleResource, OmitResource: true, Expected: refused},
		{Name: "isis_refuses_token_parameters", ClaimSet: "isis", Grant: grantClientCredentials, Resource: exampleResource, TokenParameters: audience, Expected: refused},
		{Name: "empty_token_parameter_name", ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, TokenParameters: map[string]string{"": "x"}, Expected: refused},
	}
	for _, name := range reservedTokenParameters {
		cases = append(cases, tokenRequestCase{Name: "reserved_token_parameter_" + name, ClaimSet: "standard", Grant: grantClientCredentials, Resource: exampleResource, TokenParameters: map[string]string{name: "x"}, Expected: refused})
	}
	return cases
}
