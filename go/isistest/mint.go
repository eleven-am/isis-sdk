package isistest

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	TypeAssertion    = "isis-assertion+jwt"
	TypeAccessToken  = "at+jwt"
	TypeLogoutToken  = "logout+jwt"
	BackChannelEvent = "http://schemas.openid.net/event/backchannel-logout"
)

func (server *Server) StandardClaims(audience string, lifetime time.Duration) map[string]any {
	issuedAt := server.now()
	return map[string]any{
		"iss": server.URL(),
		"aud": audience,
		"iat": issuedAt.Unix(),
		"nbf": issuedAt.Unix(),
		"exp": issuedAt.Add(lifetime).Unix(),
		"jti": randomID(),
	}
}

func (server *Server) Sign(tokenType string, claims map[string]any) string {
	server.mu.Lock()
	signing := server.keys[len(server.keys)-1]
	server.mu.Unlock()
	return signing.sign(server.t, tokenType, claims)
}

const typeIDToken = "JWT"

func (server *Server) StandardAccessToken(tokenType string, audience string, claims map[string]any) string {
	return server.signStandard(tokenType, audience, time.Hour, claims)
}

func (server *Server) StandardAssertion(tokenType string, audience string, claims map[string]any) string {
	return server.signStandard(tokenType, audience, time.Minute, claims)
}

func (server *Server) StandardIDToken(clientID string, claims map[string]any) string {
	return server.signStandard(typeIDToken, clientID, time.Hour, claims)
}

func (server *Server) signStandard(tokenType string, audience string, lifetime time.Duration, claims map[string]any) string {
	signed := server.StandardClaims(audience, lifetime)
	for name, value := range claims {
		signed[name] = value
	}
	return server.Sign(tokenType, signed)
}

func (server *Server) PublicKeyPEM() []byte {
	server.mu.Lock()
	defer server.mu.Unlock()
	encoded, err := x509.MarshalPKIXPublicKey(server.keys[len(server.keys)-1].private.Public())
	if err != nil {
		server.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded})
}

func (server *Server) AssertionFor(audience string, caller isis.Caller) string {
	claims := server.StandardClaims(audience, time.Minute)
	callerClaims(claims, caller)
	return server.Sign(TypeAssertion, claims)
}

// AssertionBoundTo returns an assertion like AssertionFor that also carries the htm and htu claims
// of the request it was minted for, as current isis servers sign them.
func (server *Server) AssertionBoundTo(audience string, caller isis.Caller, method, target string) string {
	claims := server.StandardClaims(audience, time.Minute)
	callerClaims(claims, caller)
	claims["htm"], claims["htu"] = method, target
	return server.Sign(TypeAssertion, claims)
}

type AccessToken struct {
	Resource   string
	Caller     isis.Caller
	Lifetime   time.Duration
	Thumbprint string
	AuthTime   time.Time
	ACR        string
	AMR        []string
}

func (server *Server) AccessToken(spec AccessToken) string {
	lifetime := spec.Lifetime
	if lifetime == 0 {
		lifetime = time.Hour
	}
	claims := server.StandardClaims(spec.Resource, lifetime)
	callerClaims(claims, spec.Caller)
	delete(claims, "credential")
	claims["client_id"], claims["scope"] = spec.Caller.ClientID, strings.Join(slices.Sorted(slices.Values(spec.Caller.Scopes)), " ")
	claims["groups"] = nonNil(spec.Caller.Groups)
	if !spec.AuthTime.IsZero() {
		claims["auth_time"] = spec.AuthTime.Unix()
	}
	setUnlessEmpty(claims, "acr", spec.ACR)
	setAuthenticationMethods(claims, spec.AMR)
	if spec.Thumbprint != "" {
		claims["cnf"] = map[string]any{"jkt": spec.Thumbprint}
	}
	return server.Sign(TypeAccessToken, claims)
}

func callerClaims(claims map[string]any, caller isis.Caller) {
	claims["sub"] = caller.Subject
	claims["credential"] = string(caller.Credential)
	claims["subject_type"] = string(caller.Kind)
	setUnlessEmpty(claims, "client_id", caller.ClientID)
	setUnlessEmpty(claims, "scope", strings.Join(slices.Sorted(slices.Values(caller.Scopes)), " "))
	if len(caller.Groups) > 0 {
		claims["groups"] = caller.Groups
	}
	if caller.Actor != "" {
		claims["act"] = map[string]any{"sub": caller.Actor}
	}
	if person := caller.Person; person != nil {
		personClaims(claims, person)
	}
	if service := caller.Service; service != nil {
		setUnlessEmpty(claims, "service_name", service.Name)
		setUnlessEmpty(claims, "service_slug", service.Slug)
		setUnlessEmpty(claims, "owner_id", service.OwnerID)
	}
}

func personClaims(claims map[string]any, person *isis.Person) {
	setUnlessEmpty(claims, "email", person.Email)
	claims["email_verified"] = person.EmailVerified
	setUnlessEmpty(claims, "name", person.Name)
	setUnlessEmpty(claims, "given_name", person.GivenName)
	setUnlessEmpty(claims, "family_name", person.FamilyName)
	setUnlessEmpty(claims, "picture", person.Picture)
}

func setAuthenticationMethods(claims map[string]any, methods []string) {
	if len(methods) > 0 {
		claims["amr"] = methods
	}
}

func setUnlessEmpty(claims map[string]any, name string, value string) {
	if value != "" {
		claims[name] = value
	}
}

type LogoutToken struct {
	ClientID  string
	Subject   string
	SessionID string
	WithNonce bool
	NoEvent   bool
}

func (server *Server) LogoutToken(spec LogoutToken) string {
	claims := server.StandardClaims(spec.ClientID, 2*time.Minute)
	if spec.Subject != "" {
		claims["sub"] = spec.Subject
	}
	if spec.SessionID != "" {
		claims["sid"] = spec.SessionID
	}
	if !spec.NoEvent {
		claims["events"] = map[string]any{BackChannelEvent: map[string]any{}}
	}
	if spec.WithNonce {
		claims["nonce"] = "forbidden"
	}
	return server.Sign(TypeLogoutToken, claims)
}

type signingKey struct {
	private   crypto.Signer
	algorithm jose.SignatureAlgorithm
	id        string
}

func (key *signingKey) sign(t interface{ Fatal(...any) }, tokenType string, claims map[string]any) string {
	options := &jose.SignerOptions{}
	if tokenType != "" {
		options = options.WithType(jose.ContentType(tokenType))
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: key.algorithm, Key: jose.JSONWebKey{Key: key.private, KeyID: key.id}},
		options,
	)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
