package isis

import (
	"context"
	"encoding/json"
	"fmt"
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
	Subject    string
	Kind       SubjectKind
	Credential Credential
	ClientID   string
	Scopes     []string
	Groups     []string
	Person     *Person
	Service    *Service
	Actor      string
	TokenID    string
	Expires    time.Time
	AuthTime   time.Time
	ACR        string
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

type callerClaims struct {
	Subject       string             `json:"sub"`
	Credential    string             `json:"credential"`
	ClientID      string             `json:"client_id"`
	SubjectType   string             `json:"subject_type"`
	Scope         string             `json:"scope"`
	ScopeList     json.RawMessage    `json:"scp"`
	Groups        []string           `json:"-"`
	Nonce         json.RawMessage    `json:"nonce"`
	AccessHash    json.RawMessage    `json:"at_hash"`
	CodeHash      json.RawMessage    `json:"c_hash"`
	Email         string             `json:"email"`
	EmailVerified bool               `json:"email_verified"`
	Name          string             `json:"name"`
	GivenName     string             `json:"given_name"`
	FamilyName    string             `json:"family_name"`
	Picture       string             `json:"picture"`
	ServiceName   string             `json:"service_name"`
	ServiceSlug   string             `json:"service_slug"`
	OwnerID       string             `json:"owner_id"`
	Actor         *actorClaim        `json:"act"`
	Confirmation  *confirmationClaim `json:"cnf"`
	TokenID       string             `json:"jti"`
	Expiry        jwt.NumericDate    `json:"exp"`
	AuthTime      jwt.NumericDate    `json:"auth_time"`
	ACR           string             `json:"acr"`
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
	groups, err := groupsAt(payload, profile.groupsPath)
	if err != nil {
		return callerClaims{}, err
	}
	claims.Groups = groups
	return claims, nil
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
	caller := Caller{
		Subject:    claims.Subject,
		Kind:       kind,
		Credential: credential,
		ClientID:   claims.ClientID,
		Scopes:     scopes,
		Groups:     slices.Clone(claims.Groups),
		TokenID:    claims.TokenID,
	}
	if claims.Actor != nil {
		caller.Actor = claims.Actor.Subject
	}
	if claims.Expiry != 0 {
		caller.Expires = claims.Expiry.Time()
	}
	if kind == SubjectService {
		caller.Service = claims.service(profile)
		return caller, nil
	}
	caller.Person = claims.person()
	caller.ACR = claims.ACR
	if claims.AuthTime != 0 {
		caller.AuthTime = claims.AuthTime.Time()
	}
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
	if !profile.isStandard() || claims.Scope != "" || len(claims.ScopeList) == 0 {
		return strings.Fields(claims.Scope), nil
	}
	var list []*string
	if json.Unmarshal(claims.ScopeList, &list) == nil {
		return scopeList(list)
	}
	var text string
	if err := json.Unmarshal(claims.ScopeList, &text); err != nil {
		return nil, fmt.Errorf("%w: scp is neither a list nor a string", ErrMalformed)
	}
	return strings.Fields(text), nil
}

func scopeList(members []*string) ([]string, error) {
	scopes := make([]string, len(members))
	for position, member := range members {
		if member == nil {
			return nil, fmt.Errorf("%w: scp holds a member that is not a string", ErrMalformed)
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

func (claims callerClaims) person() *Person {
	person := Person{Email: claims.Email, EmailVerified: claims.EmailVerified, Name: claims.Name, GivenName: claims.GivenName, FamilyName: claims.FamilyName, Picture: claims.Picture}
	if person == (Person{}) {
		return nil
	}
	return &person
}
