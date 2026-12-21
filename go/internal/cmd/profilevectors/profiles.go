package main

type profile struct {
	ClaimSet        string   `json:"claimSet"`
	Algorithms      []string `json:"algorithms"`
	AccessTokenType string   `json:"accessTokenType"`
	AssertionType   string   `json:"assertionType"`
	AssertionHeader string   `json:"assertionHeader"`
	GroupsClaim     []string `json:"groupsClaim"`
	Audience        string   `json:"audience"`
	Issuer          string   `json:"issuer"`
}

const (
	profileIsis       = "isis"
	profileKeycloak   = "keycloak"
	profilePomerium   = "pomerium"
	profileCloudflare = "cloudflare"
	profileEdwards    = "edwards"
)

const cloudflareAudienceTag = "32eafc7626e974616deaf0dca5b9a0e5b8bb1b4e5f5c3e8e3b0d4e4b8c1f0a2d"

var profiles = map[string]profile{
	profileIsis: {
		ClaimSet:        "isis",
		Algorithms:      []string{"RS256"},
		AccessTokenType: "at+jwt",
		AssertionType:   "isis-assertion+jwt",
		AssertionHeader: "x-isis-assertion",
		GroupsClaim:     []string{"groups"},
		Audience:        "https://app.example.test",
		Issuer:          "https://auth.example.test",
	},
	profileKeycloak: {
		ClaimSet:        "standard",
		Algorithms:      []string{"RS256", "ES256", "EdDSA"},
		AccessTokenType: "JWT",
		GroupsClaim:     []string{"realm_access", "roles"},
		Audience:        "home-app",
		Issuer:          "https://sso.example.test/realms/home",
	},
	profilePomerium: {
		ClaimSet:        "standard",
		Algorithms:      []string{"ES256"},
		AccessTokenType: "JWT",
		AssertionType:   "JWT",
		AssertionHeader: "x-pomerium-jwt-assertion",
		GroupsClaim:     []string{"groups"},
		Audience:        "app.example.test",
		Issuer:          "app.example.test",
	},
	profileCloudflare: {
		ClaimSet:        "standard",
		Algorithms:      []string{"RS256"},
		AccessTokenType: "JWT",
		AssertionType:   "JWT",
		AssertionHeader: "cf-access-jwt-assertion",
		GroupsClaim:     []string{"groups"},
		Audience:        cloudflareAudienceTag,
		Issuer:          "https://team.cloudflareaccess.com",
	},
	profileEdwards: {
		ClaimSet:        "standard",
		Algorithms:      []string{"EdDSA"},
		AccessTokenType: "at+jwt",
		GroupsClaim:     []string{"groups"},
		Audience:        "api://orders",
		Issuer:          "https://idp.example.test",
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
)

const (
	idTokenNonce      = "n-0S6_WzA2Mj"
	idTokenAccessHash = "77QmUPtjPfzWtF2AnpK9RQ"
	idTokenCodeHash   = "LDktKdoQak3Pk0cnXxCltA"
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
