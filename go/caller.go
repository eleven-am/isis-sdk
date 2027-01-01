package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

type SubjectKind string

const (
	SubjectUser    SubjectKind = "user"
	SubjectService SubjectKind = "service"
)

type Credential string

const (
	CredentialSession Credential = "session"
	CredentialUserKey Credential = "user_key"
	CredentialOAuth   Credential = "oauth"
)

type Person struct {
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	Picture       string
}

type Service struct {
	Name    string
	Slug    string
	OwnerID string
}

type Caller struct {
	Subject      string
	Kind         SubjectKind
	Credential   Credential
	ClientID     string
	Scopes       []string
	Groups       []string
	GroupsStated bool
	// Namespaces holds canonical ownership slugs from a verified Isis gate assertion.
	Namespaces []string
	Person     *Person
	Service    *Service
	Actor      string
	TokenID    string
	Expires    time.Time
	// CredentialExpires is the latest moment a gate assertion allows the credential to be trusted
	// without asking isis again, from the credential_exp claim. isis sends credential_exp only in gate
	// assertions; zero means unknown, never "does not expire". A standard profile never sets it, and
	// for an access token Expires is already that moment.
	CredentialExpires time.Time
	// PasskeyConfirmedAt is the live passkey time in a verified Isis gate assertion. Zero is absent.
	PasskeyConfirmedAt time.Time
	confirmation       gateConfirmation
	AuthTime           time.Time
	ACR                string
	// AMR holds the amr claim: the RFC 8176 authentication method references of the sign-in. It is nil
	// when the token carries none, as access tokens and gate assertions do.
	AMR              []string
	claims           json.RawMessage
	isisGateVerified bool
}

func (caller Caller) Claims(into any) error {
	if len(caller.claims) == 0 {
		return errors.New("isis: the caller has no verified claims")
	}
	return json.Unmarshal(caller.claims, into)
}

// HasGroup reports whether caller is a member of the group named name.
func (caller Caller) HasGroup(name string) bool {
	return slices.Contains(caller.Groups, name)
}

func (caller Caller) HasScope(scope string) bool {
	return slices.Contains(caller.Scopes, scope)
}

type callerContextKey struct{}

func ContextWithCaller(ctx context.Context, caller Caller) context.Context {
	return context.WithValue(ctx, callerContextKey{}, caller)
}

func CallerFrom(ctx context.Context) (Caller, bool) {
	caller, found := ctx.Value(callerContextKey{}).(Caller)
	return caller, found
}

type actorClaim struct {
	Subject string `json:"sub"`
}

type confirmationClaim struct {
	Thumbprint string `json:"jkt"`
}

type verifiedFlag bool

func (flag *verifiedFlag) UnmarshalJSON(value []byte) error {
	switch string(value) {
	case `true`, `"true"`:
		*flag = true
	case `false`, `"false"`, `null`:
		*flag = false
	default:
		return errors.New("email_verified must be a boolean")
	}
	return nil
}

// profileText is a profile claim read leniently: a value that is not a JSON string is absent. Third-party
// issuers send email, name and similar claims in shapes isis never does, and a profile field is not worth
// refusing the whole token for.
type profileText string

func (text *profileText) UnmarshalJSON(value []byte) error {
	var decoded string
	if json.Unmarshal(value, &decoded) != nil {
		decoded = ""
	}
	*text = profileText(decoded)
	return nil
}

type callerClaims struct {
	Subject       string             `json:"sub"`
	Credential    string             `json:"credential"`
	ClientID      string             `json:"client_id"`
	SubjectType   string             `json:"subject_type"`
	Scope         json.RawMessage    `json:"scope"`
	ScopeList     json.RawMessage    `json:"scp"`
	Groups        []string           `json:"-"`
	GroupsStated  bool               `json:"-"`
	Nonce         json.RawMessage    `json:"nonce"`
	AccessHash    json.RawMessage    `json:"at_hash"`
	CodeHash      json.RawMessage    `json:"c_hash"`
	Email         profileText        `json:"email"`
	EmailVerified verifiedFlag       `json:"email_verified"`
	Name          profileText        `json:"name"`
	Username      json.RawMessage    `json:"preferred_username"`
	GivenName     profileText        `json:"given_name"`
	FamilyName    profileText        `json:"family_name"`
	Picture       profileText        `json:"picture"`
	ServiceName   string             `json:"service_name"`
	ServiceSlug   string             `json:"service_slug"`
	OwnerID       string             `json:"owner_id"`
	Actor         *actorClaim        `json:"act"`
	Confirmation  *confirmationClaim `json:"cnf"`
	TokenID       string             `json:"jti"`
	Method        *string            `json:"htm"`
	Target        *string            `json:"htu"`
	Expiry        jwt.NumericDate    `json:"exp"`
	CredentialExp json.RawMessage    `json:"credential_exp"`
	Namespaces    json.RawMessage    `json:"isis_namespaces"`
	AuthTime      jwt.NumericDate    `json:"auth_time"`
	ACR           string             `json:"acr"`
	AMR           json.RawMessage    `json:"amr"`
	payload       json.RawMessage
}

func (claims callerClaims) carriesIdentityTokenClaims() bool {
	return claims.Nonce != nil || claims.AccessHash != nil || claims.CodeHash != nil
}

func (claims callerClaims) thumbprint() string {
	if claims.Confirmation == nil {
		return ""
	}
	return claims.Confirmation.Thumbprint
}

func (profile Profile) decodeClaims(payload []byte) (callerClaims, error) {
	var claims callerClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return callerClaims{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	groups, stated, err := groupsAt(payload, profile.groupsPath, profile.isStandard())
	if err != nil {
		return callerClaims{}, err
	}
	if claims.Confirmation != nil && claims.Confirmation.Thumbprint == "" {
		return callerClaims{}, fmt.Errorf("%w: cnf must carry a jkt", ErrMalformed)
	}
	claims.Groups, claims.GroupsStated = groups, stated
	claims.payload = slices.Clone(payload)
	return claims, nil
}

const (
	minCredentialExpiry = -62135596800
	maxCredentialExpiry = 253402300799
)

// credentialExpiry reads the credential_exp claim, which only the isis profile defines: absent is
// zero (unknown), a number is truncated to seconds (a result of zero is unknown too), anything else
// (a string, null) or a number outside years 1 to 9999 is ErrMalformed. A
// standard profile never reads it.
func (claims callerClaims) credentialExpiry(profile Profile) (time.Time, error) {
	if profile.isStandard() || claims.CredentialExp == nil {
		return time.Time{}, nil
	}
	var seconds float64
	text := strings.TrimSpace(string(claims.CredentialExp))
	if text == "" || (text[0] != '-' && (text[0] < '0' || text[0] > '9')) || json.Unmarshal(claims.CredentialExp, &seconds) != nil {
		return time.Time{}, fmt.Errorf("%w: credential_exp must be a number", ErrMalformed)
	}
	whole := math.Trunc(seconds)
	if math.IsNaN(whole) || whole < minCredentialExpiry || whole > maxCredentialExpiry {
		return time.Time{}, fmt.Errorf("%w: credential_exp is out of range", ErrMalformed)
	}
	if whole == 0 {
		return time.Time{}, nil
	}
	return time.Unix(int64(whole), 0), nil
}

func (claims callerClaims) caller(profile Profile, surface Credential) (Caller, error) {
	kind, credential, err := claims.identity(profile, surface)
	if err != nil {
		return Caller{}, err
	}
	if claims.Subject == "" {
		return Caller{}, fmt.Errorf("%w: sub is required", ErrMalformed)
	}
	scopes, err := claims.scopes(profile)
	if err != nil {
		return Caller{}, err
	}
	methods, err := claims.authenticationMethods()
	if err != nil {
		return Caller{}, err
	}
	credentialExpires, err := claims.credentialExpiry(profile)
	if err != nil {
		return Caller{}, err
	}
	caller := Caller{
		Subject:           claims.Subject,
		Kind:              kind,
		Credential:        credential,
		ClientID:          claims.ClientID,
		Scopes:            scopes,
		Groups:            slices.Clone(claims.Groups),
		GroupsStated:      claims.GroupsStated,
		TokenID:           claims.TokenID,
		ACR:               claims.ACR,
		AMR:               methods,
		claims:            claims.payload,
		CredentialExpires: credentialExpires,
	}
	if claims.Actor != nil {
		caller.Actor = claims.Actor.Subject
	}
	if claims.Expiry != 0 {
		caller.Expires = claims.Expiry.Time()
	}
	if claims.AuthTime != 0 {
		caller.AuthTime = claims.AuthTime.Time()
	}
	if kind == SubjectService {
		caller.Service = claims.service(profile)
		return caller, nil
	}
	person, err := claims.profilePerson(profile)
	if err != nil {
		return Caller{}, err
	}
	caller.Person = person
	return caller, nil
}

func (claims callerClaims) identity(profile Profile, surface Credential) (SubjectKind, Credential, error) {
	if profile.isStandard() {
		return claims.standardKind(), surface, nil
	}
	kind, err := claims.kind()
	if err != nil {
		return "", "", err
	}
	credential, err := claims.credential(surface)
	return kind, credential, err
}

func (claims callerClaims) standardKind() SubjectKind {
	if claims.ClientID != "" && claims.Subject == claims.ClientID {
		return SubjectService
	}
	return SubjectUser
}

func (claims callerClaims) scopes(profile Profile) ([]string, error) {
	if profile.isStandard() {
		return claims.standardScopes()
	}
	return claims.isisScopes()
}

func (claims callerClaims) isisScopes() ([]string, error) {
	if isAbsent(claims.Scope) {
		return []string{}, nil
	}
	var text string
	if err := json.Unmarshal(claims.Scope, &text); err != nil {
		return nil, fmt.Errorf("%w: scope must be a string", ErrMalformed)
	}
	return strings.Fields(text), nil
}

func (claims callerClaims) standardScopes() ([]string, error) {
	if !isAbsent(claims.Scope) {
		var text string
		if json.Unmarshal(claims.Scope, &text) != nil {
			return namedStrings("scope", claims.Scope)
		}
		if text != "" {
			return strings.Fields(text), nil
		}
	}
	if len(claims.ScopeList) == 0 {
		return []string{}, nil
	}
	var text string
	if json.Unmarshal(claims.ScopeList, &text) == nil {
		return strings.Fields(text), nil
	}
	return namedStrings("scp", claims.ScopeList)
}

func (claims callerClaims) authenticationMethods() ([]string, error) {
	if len(claims.AMR) == 0 || string(claims.AMR) == "null" {
		return nil, nil
	}
	return namedStrings("amr", claims.AMR)
}

func namedStrings(claim string, value json.RawMessage) ([]string, error) {
	var members []*string
	if err := json.Unmarshal(value, &members); err != nil {
		return nil, fmt.Errorf("%w: %s is not a list of strings", ErrMalformed, claim)
	}
	scopes := make([]string, len(members))
	for position, member := range members {
		if member == nil {
			return nil, fmt.Errorf("%w: %s holds a member that is not a string", ErrMalformed, claim)
		}
		scopes[position] = *member
	}
	return scopes, nil
}

func (claims callerClaims) service(profile Profile) *Service {
	if profile.isStandard() {
		return &Service{}
	}
	return &Service{Name: claims.ServiceName, Slug: claims.ServiceSlug, OwnerID: claims.OwnerID}
}

func (claims callerClaims) kind() (SubjectKind, error) {
	switch SubjectKind(claims.SubjectType) {
	case "":
		return "", fmt.Errorf("%w: subject_type is required", ErrMalformed)
	case SubjectUser:
		return SubjectUser, nil
	case SubjectService:
		return SubjectService, nil
	}
	return "", fmt.Errorf("%w: unknown subject_type %q", ErrMalformed, claims.SubjectType)
}

func (claims callerClaims) credential(fallback Credential) (Credential, error) {
	switch Credential(claims.Credential) {
	case "":
		if fallback == "" {
			return "", fmt.Errorf("%w: credential is required", ErrMalformed)
		}
		return fallback, nil
	case CredentialSession, CredentialUserKey, CredentialOAuth:
		return Credential(claims.Credential), nil
	}
	return "", fmt.Errorf("%w: unknown credential %q", ErrMalformed, claims.Credential)
}

func (claims callerClaims) profilePerson(profile Profile) (*Person, error) {
	name, err := profile.displayName(string(claims.Name), claims.Username)
	if err != nil {
		return nil, err
	}
	person := Person{Email: string(claims.Email), EmailVerified: bool(claims.EmailVerified), Name: name, GivenName: string(claims.GivenName), FamilyName: string(claims.FamilyName), Picture: string(claims.Picture)}
	if person == (Person{}) {
		return nil, nil
	}
	return &person, nil
}
