package main

type vectorInput struct {
	Name     string `json:"name"`
	Profile  string `json:"profile"`
	Surface  string `json:"surface"`
	Token    string `json:"token"`
	Nonce    string `json:"nonce,omitempty"`
	VerifyAt int64  `json:"verifyAt"`

	ACRValues []string `json:"acrValues,omitempty"`
}

type personJSON struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	Name          string `json:"name"`
	GivenName     string `json:"givenName"`
	FamilyName    string `json:"familyName"`
	Picture       string `json:"picture"`
}

type serviceJSON struct {
	Name    string `json:"name"`
	Slug    string `json:"slug"`
	OwnerID string `json:"ownerId"`
}

type callerJSON struct {
	Subject    string   `json:"subject"`
	Kind       string   `json:"kind"`
	Credential string   `json:"credential"`
	ClientID   string   `json:"clientId"`
	Scopes     []string `json:"scopes"`
	Groups     []string `json:"groups"`

	GroupsStated bool `json:"groupsStated"`

	Person   *personJSON  `json:"person"`
	Service  *serviceJSON `json:"service"`
	Actor    string       `json:"actor"`
	TokenID  string       `json:"tokenId"`
	Expires  int64        `json:"expires"`
	AuthTime int64        `json:"authTime"`
	ACR      string       `json:"acr"`
	AMR      []string     `json:"amr,omitempty"`
}

type positiveExpectation struct {
	Caller    callerJSON `json:"caller"`
	SessionID *string    `json:"sessionId,omitempty"`
}

type positiveCase struct {
	vectorInput
	Expected positiveExpectation `json:"expected"`
}

type negativeExpectation struct {
	Error string `json:"error"`
}

type negativeCase struct {
	vectorInput
	Expected negativeExpectation `json:"expected"`
}

const (
	errorDisallowedAlgorithm = "disallowed_alg"
	errorWrongType           = "wrong_typ"
	errorBadSignature        = "bad_signature"
	errorWrongAudience       = "wrong_aud"
	errorWrongIssuer         = "wrong_iss"
	errorExpired             = "expired"
	errorNotYetValid         = "not_yet_valid"
	errorMalformed           = "malformed"
)

func input(name, profile, surface, token string) vectorInput {
	return vectorInput{Name: name, Profile: profile, Surface: surface, Token: token, VerifyAt: verifyAt}
}

func identityInput(name, profile, token string) vectorInput {
	vector := input(name, profile, surfaceID, token)
	vector.Nonce = idTokenNonce
	return vector
}

func stepUpInput(name, profile, token string, acrValues ...string) vectorInput {
	vector := identityInput(name, profile, token)
	vector.ACRValues = acrValues
	return vector
}

func positive(vector vectorInput, caller callerJSON) positiveCase {
	return positiveCase{vectorInput: vector, Expected: positiveExpectation{Caller: caller}}
}

func positiveSignIn(vector vectorInput, caller callerJSON, sessionID string) positiveCase {
	return positiveCase{vectorInput: vector, Expected: positiveExpectation{Caller: caller, SessionID: &sessionID}}
}

func negative(vector vectorInput, code string) negativeCase {
	return negativeCase{vectorInput: vector, Expected: negativeExpectation{Error: code}}
}

func statedGroups(groups ...string) func(*callerJSON) {
	return func(caller *callerJSON) {
		caller.Groups = append([]string{}, groups...)
		caller.GroupsStated = true
	}
}

func standardUser(subject, credential string, overrides func(*callerJSON)) callerJSON {
	caller := callerJSON{
		Subject: subject, Kind: "user", Credential: credential,
		Scopes: []string{}, Groups: []string{}, Expires: expires,
	}
	if overrides != nil {
		overrides(&caller)
	}
	return caller
}
