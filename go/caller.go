package isis

import (
	"context"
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
	Groups        []string           `json:"groups"`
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

func (claims callerClaims) thumbprint() string {
	if claims.Confirmation == nil {
		return ""
	}
	return claims.Confirmation.Thumbprint
}

func (claims callerClaims) caller(defaultCredential Credential) (Caller, error) {
	kind, err := claims.kind()
	if err != nil {
		return Caller{}, err
	}
	credential, err := claims.credential(defaultCredential)
	if err != nil {
		return Caller{}, err
	}
	if claims.Subject == "" {
		return Caller{}, fmt.Errorf("%w: sub is required", ErrMalformed)
	}
	caller := Caller{
		Subject:    claims.Subject,
		Kind:       kind,
		Credential: credential,
		ClientID:   claims.ClientID,
		Scopes:     strings.Fields(claims.Scope),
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
		caller.Service = &Service{Name: claims.ServiceName, Slug: claims.ServiceSlug, OwnerID: claims.OwnerID}
		return caller, nil
	}
	caller.Person = claims.person()
	caller.ACR = claims.ACR
	if claims.AuthTime != 0 {
		caller.AuthTime = claims.AuthTime.Time()
	}
	return caller, nil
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
