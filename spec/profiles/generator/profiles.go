package main

type profile struct {
	ClaimSet             string   `json:"claimSet"`
	Algorithms           []string `json:"algorithms,omitempty"`
	AdvertisedAlgorithms []string `json:"advertisedAlgorithms,omitempty"`
	AccessTokenTypes     []string `json:"accessTokenTypes"`
	AssertionType        string   `json:"assertionType"`
	AssertionHeader      string   `json:"assertionHeader"`
	GroupsClaim          []string `json:"groupsClaim"`
	Audience             string   `json:"audience"`
	Issuer               string   `json:"issuer"`

	ClientAssertionAudience string `json:"clientAssertionAudience"`
}

const (
	assertionAudienceIssuer   = "issuer"
	assertionAudienceEndpoint = "endpoint"
)

const (
	profileIsis       = "isis"
	profileKeycloak   = "keycloak"
	profilePomerium   = "pomerium"
	profileCloudflare = "cloudflare"
	profileEdwards    = "edwards"
	profileAuthentik  = "authentik"
	profileDiscovered = "discovered"
	profileSilent     = "silent"
	profileOkta       = "okta"
)

const cloudflareAudienceTag = "32eafc7626e974616deaf0dca5b9a0e5b8bb1b4e5f5c3e8e3b0d4e4b8c1f0a2d"

var profiles = map[string]profile{
	profileIsis: {
		ClaimSet:                "isis",
		Algorithms:              []string{"RS256"},
		AccessTokenTypes:        []string{"at+jwt"},
		AssertionType:           "isis-assertion+jwt",
		AssertionHeader:         "x-isis-assertion",
		GroupsClaim:             []string{"groups"},
		Audience:                "https://app.example.test",
		Issuer:                  "https://auth.example.test",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileKeycloak: {
		ClaimSet:                "standard",
		Algorithms:              []string{"RS256", "ES256", "EdDSA"},
		AccessTokenTypes:        []string{"JWT"},
		GroupsClaim:             []string{"realm_access", "roles"},
		Audience:                "home-app",
		Issuer:                  "https://sso.example.test/realms/home",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profilePomerium: {
		ClaimSet:                "standard",
		Algorithms:              []string{"ES256"},
		AccessTokenTypes:        []string{"JWT"},
		AssertionType:           "JWT",
		AssertionHeader:         "x-pomerium-jwt-assertion",
		GroupsClaim:             []string{"groups"},
		Audience:                "app.example.test",
		Issuer:                  "app.example.test",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileCloudflare: {
		ClaimSet:                "standard",
		Algorithms:              []string{"RS256"},
		AccessTokenTypes:        []string{"JWT"},
		AssertionType:           "JWT",
		AssertionHeader:         "cf-access-jwt-assertion",
		GroupsClaim:             []string{"groups"},
		Audience:                cloudflareAudienceTag,
		Issuer:                  "https://team.cloudflareaccess.com",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileEdwards: {
		ClaimSet:                "standard",
		Algorithms:              []string{"EdDSA"},
		AccessTokenTypes:        []string{"at+jwt"},
		GroupsClaim:             []string{"groups"},
		Audience:                "api://orders",
		Issuer:                  "https://idp.example.test",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileAuthentik: {
		ClaimSet:                "standard",
		Algorithms:              []string{"RS256"},
		AccessTokenTypes:        []string{"at+jwt", "JWT"},
		GroupsClaim:             []string{"groups"},
		Audience:                "authentik-app",
		Issuer:                  "https://authentik.example.test/application/o/app/",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileDiscovered: {
		ClaimSet:                "standard",
		AdvertisedAlgorithms:    []string{"HS256", "ES256", "EdDSA", "none"},
		AccessTokenTypes:        []string{"at+jwt"},
		GroupsClaim:             []string{"groups"},
		Audience:                "api://discovered",
		Issuer:                  "https://discovered.example.test",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileSilent: {
		ClaimSet:                "standard",
		AccessTokenTypes:        []string{"at+jwt"},
		GroupsClaim:             []string{"groups"},
		Audience:                "api://silent",
		Issuer:                  "https://silent.example.test",
		ClientAssertionAudience: assertionAudienceIssuer,
	},
	profileOkta: {
		ClaimSet:                "standard",
		Algorithms:              []string{"RS256"},
		AccessTokenTypes:        []string{"at+jwt"},
		GroupsClaim:             []string{"groups"},
		Audience:                "api://default",
		Issuer:                  "https://acme.okta.example.test/oauth2/default",
		ClientAssertionAudience: assertionAudienceEndpoint,
	},
}

const (
	surfaceAccess    = "access"
	surfaceAssertion = "assertion"
	surfaceID        = "id"
)

const (
	verifyAt = 1797768010
	issuedAt = 1797768000
	expires  = 1797771600

	leewaySeconds = 30
)

const (
	idTokenNonce      = "n-0S6_WzA2Mj"
	idTokenAccessHash = "77QmUPtjPfzWtF2AnpK9RQ"
	idTokenCodeHash   = "LDktKdoQak3Pk0cnXxCltA"
)

const (
	certificateThumbprint = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
)

func tokenClaims(name string, audience any, overrides map[string]any) map[string]any {
	claims := map[string]any{
		"iss": profiles[name].Issuer,
		"sub": "user-1",
		"iat": issuedAt,
		"exp": expires,
	}
	if audience != nil {
		claims["aud"] = audience
	}
	for claim, value := range overrides {
		if value == nil {
			delete(claims, claim)
			continue
		}
		claims[claim] = value
	}
	return claims
}
