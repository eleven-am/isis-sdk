package isis

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

const vectorLeeway = 30 * time.Second

type profileVector struct {
	ClaimSet             string   `json:"claimSet"`
	Algorithms           []string `json:"algorithms"`
	AdvertisedAlgorithms []string `json:"advertisedAlgorithms"`
	AccessTokenTypes     []string `json:"accessTokenTypes"`
	AssertionType        string   `json:"assertionType"`
	AssertionHeader      string   `json:"assertionHeader"`
	GroupsClaim          []string `json:"groupsClaim"`
	Audience             string   `json:"audience"`
	Issuer               string   `json:"issuer"`
}

type profileCase struct {
	Name     string `json:"name"`
	Profile  string `json:"profile"`
	Surface  string `json:"surface"`
	Token    string `json:"token"`
	Nonce    string `json:"nonce"`
	VerifyAt int64  `json:"verifyAt"`

	ACRValues []string `json:"acrValues"`

	Expected struct {
		Caller    *vectorCallerShape `json:"caller"`
		SessionID string             `json:"sessionId"`
		Error     string             `json:"error"`
	} `json:"expected"`
}

type vectorCallerShape struct {
	Subject    string       `json:"subject"`
	Kind       string       `json:"kind"`
	Credential string       `json:"credential"`
	ClientID   string       `json:"clientId"`
	Scopes     []string     `json:"scopes"`
	Groups     []string     `json:"groups"`
	Stated     bool         `json:"groupsStated"`
	Person     *vectorHuman `json:"person"`
	Service    *vectorOwned `json:"service"`
	Actor      string       `json:"actor"`
	TokenID    string       `json:"tokenId"`
	Expires    int64        `json:"expires"`
	AuthTime   int64        `json:"authTime"`
	ACR        string       `json:"acr"`
	AMR        []string     `json:"amr"`
}

type vectorHuman struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	Name          string `json:"name"`
	GivenName     string `json:"givenName"`
	FamilyName    string `json:"familyName"`
	Picture       string `json:"picture"`
}

type vectorOwned struct {
	Name    string `json:"name"`
	Slug    string `json:"slug"`
	OwnerID string `json:"ownerId"`
}

type groupsCase struct {
	Name     string         `json:"name"`
	ClaimSet string         `json:"claimSet"`
	Claims   map[string]any `json:"claims"`
	Path     []string       `json:"path"`
	Expected struct {
		Groups []string `json:"groups"`
		Stated bool     `json:"stated"`
		Error  string   `json:"error"`
	} `json:"expected"`
}

func readProfileVectors[T any](t *testing.T, name string) T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "profiles", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	var decoded T
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return decoded
}

func vectorProfile(t *testing.T, definition profileVector) Profile {
	t.Helper()
	if definition.ClaimSet == "isis" {
		return ProfileIsis()
	}
	profile, err := Standard(StandardProfile{
		Algorithms:       definition.Algorithms,
		AccessTokenTypes: definition.AccessTokenTypes,
		AssertionType:    definition.AssertionType,
		AssertionHeader:  definition.AssertionHeader,
		GroupsClaim:      definition.GroupsClaim,
	})
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func vectorIssuerFor(t *testing.T, definition profileVector, at int64) *Issuer {
	t.Helper()
	keys := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		raw, err := os.ReadFile(filepath.Join("..", "spec", "profiles", "v1", "jwks.json"))
		if err != nil {
			http.Error(response, err.Error(), http.StatusInternalServerError)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write(raw)
	}))
	t.Cleanup(keys.Close)
	issuer, err := NewIssuer(IssuerMetadata{
		Issuer:                definition.Issuer,
		JWKSURI:               keys.URL,
		TokenEndpoint:         "https://idp.example.test/token",
		AuthorizationEndpoint: "https://idp.example.test/authorize",
		SigningAlgorithms:     definition.AdvertisedAlgorithms,
	}, WithHTTPClient(keys.Client()), WithAllowInsecureRequests(), WithProfile(vectorProfile(t, definition)), WithLeeway(vectorLeeway), WithClock(func() time.Time { return time.Unix(at, 0) }))
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

type vectorOutcome struct {
	caller    Caller
	sessionID string
}

func runProfileCase(t *testing.T, definition profileVector, entry profileCase) (vectorOutcome, error) {
	t.Helper()
	issuer := vectorIssuerFor(t, definition, entry.VerifyAt)
	switch entry.Surface {
	case "access":
		return verifyVectorAccess(t, issuer, definition, entry)
	case "assertion":
		return verifyVectorAssertion(t, issuer, definition, entry)
	case "id":
		return verifyVectorIDToken(t, issuer, definition, entry)
	}
	t.Fatalf("unknown surface %q", entry.Surface)
	return vectorOutcome{}, nil
}

func verifyVectorAccess(t *testing.T, issuer *Issuer, definition profileVector, entry profileCase) (vectorOutcome, error) {
	t.Helper()
	resource, err := issuer.Resource(ResourceConfig{URI: "https://api.example.test/v1", Audience: definition.Audience})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://api.example.test/v1", nil)
	request.Header.Set("Authorization", "Bearer "+entry.Token)
	caller, err := resource.Verify(request)
	return vectorOutcome{caller: caller}, err
}

func verifyVectorAssertion(t *testing.T, issuer *Issuer, definition profileVector, entry profileCase) (vectorOutcome, error) {
	t.Helper()
	gate, err := issuer.Gate(definition.Audience)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	request.Header.Set(definition.AssertionHeader, entry.Token)
	caller, err := gate.Verify(request)
	return vectorOutcome{caller: caller}, err
}

func verifyVectorIDToken(t *testing.T, issuer *Issuer, definition profileVector, entry profileCase) (vectorOutcome, error) {
	t.Helper()
	app, err := issuer.App(AppConfig{ClientID: definition.Audience, Auth: ClientSecret("secret"), RedirectURL: "https://app.example.test/callback", StateKey: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	tokens := (&oauth2.Token{AccessToken: "access", TokenType: "Bearer"}).WithExtra(map[string]any{"id_token": entry.Token})
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/callback", nil)
	signedIn, err := app.signedIn(request, tokens, flow{Nonce: entry.Nonce, ACRValues: entry.ACRValues})
	caller := signedIn.Caller
	caller.ClientID, caller.Expires = "", time.Time{}
	return vectorOutcome{caller: caller, sessionID: signedIn.SessionID}, err
}

func vectorErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrDisallowedAlgorithm):
		return "disallowed_alg"
	case errors.Is(err, ErrWrongType):
		return "wrong_typ"
	case errors.Is(err, ErrSignature):
		return "bad_signature"
	case errors.Is(err, ErrAudience):
		return "wrong_aud"
	case errors.Is(err, ErrIssuerMismatch):
		return "wrong_iss"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrNonceMismatch):
		return "malformed"
	}
	return "unclassified: " + err.Error()
}

func shapeOf(caller Caller) vectorCallerShape {
	shape := vectorCallerShape{
		Subject:    caller.Subject,
		Kind:       string(caller.Kind),
		Credential: string(caller.Credential),
		ClientID:   caller.ClientID,
		Scopes:     caller.Scopes,
		Groups:     caller.Groups,
		Stated:     caller.GroupsStated,
		Actor:      caller.Actor,
		TokenID:    caller.TokenID,
		ACR:        caller.ACR,
	}
	if len(caller.AMR) > 0 {
		shape.AMR = caller.AMR
	}
	if !caller.Expires.IsZero() {
		shape.Expires = caller.Expires.Unix()
	}
	if !caller.AuthTime.IsZero() {
		shape.AuthTime = caller.AuthTime.Unix()
	}
	if person := caller.Person; person != nil {
		shape.Person = &vectorHuman{Email: person.Email, EmailVerified: person.EmailVerified, Name: person.Name, GivenName: person.GivenName, FamilyName: person.FamilyName, Picture: person.Picture}
	}
	if service := caller.Service; service != nil {
		shape.Service = &vectorOwned{Name: service.Name, Slug: service.Slug, OwnerID: service.OwnerID}
	}
	return shape
}

func TestProfileVectorsAcceptEveryPositiveCase(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	for _, entry := range readProfileVectors[[]profileCase](t, "positive.json") {
		t.Run(entry.Name, func(t *testing.T) {
			outcome, err := runProfileCase(t, definitions[entry.Profile], entry)
			if err != nil {
				t.Fatal(err)
			}
			want := *entry.Expected.Caller
			if entry.Surface == "id" {
				want.ClientID, want.Expires = "", 0
			}
			requireRawClaims(t, outcome.caller, entry.Token)
			if got := shapeOf(outcome.caller); !reflect.DeepEqual(got, want) {
				t.Fatalf("caller mismatch\n got  %+v\n want %+v", got, want)
			}
			if entry.Surface == "id" && outcome.sessionID != entry.Expected.SessionID {
				t.Fatalf("session id %q, want %q", outcome.sessionID, entry.Expected.SessionID)
			}
		})
	}
}

func requireRawClaims(t *testing.T, caller Caller, token string) {
	t.Helper()
	segments := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal(payload, &want); err != nil {
		t.Fatal(err)
	}
	if err := caller.Claims(&got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("raw claims mismatch\n got  %v\n want %v", got, want)
	}
}

func TestProfileVectorsRefuseEveryNegativeCase(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	for _, entry := range readProfileVectors[[]profileCase](t, "negative.json") {
		t.Run(entry.Name, func(t *testing.T) {
			_, err := runProfileCase(t, definitions[entry.Profile], entry)
			if err == nil {
				t.Fatal("the token was accepted")
			}
			if got := vectorErrorCode(err); got != entry.Expected.Error {
				t.Fatalf("refused as %s (%v), want %s", got, err, entry.Expected.Error)
			}
		})
	}
}

func TestProfileVectorsReadGroupsAlongTheClaimPath(t *testing.T) {
	for _, entry := range readProfileVectors[[]groupsCase](t, "groups.json") {
		t.Run(entry.Name, func(t *testing.T) {
			payload, err := json.Marshal(entry.Claims)
			if err != nil {
				t.Fatal(err)
			}
			groups, stated, err := groupsAt(payload, entry.Path, entry.ClaimSet == "standard")
			if entry.Expected.Error != "" {
				if !errors.Is(err, ErrMalformed) {
					t.Fatalf("expected a malformed refusal, got groups %v, error %v", groups, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(groups, entry.Expected.Groups) || stated != entry.Expected.Stated {
				t.Fatalf("groups %v stated %v, want %v stated %v", groups, stated, entry.Expected.Groups, entry.Expected.Stated)
			}
		})
	}
}

func TestProfileVectorsAgreeOnConfiguration(t *testing.T) {
	type configurationCase struct {
		Name             string   `json:"name"`
		AccessTokenTypes []string `json:"accessTokenTypes"`
		Outcome          string   `json:"outcome"`
	}
	for _, entry := range readProfileVectors[[]configurationCase](t, "configuration.json") {
		t.Run(entry.Name, func(t *testing.T) {
			_, err := Standard(StandardProfile{AccessTokenTypes: entry.AccessTokenTypes})
			if refused := err != nil; refused != (entry.Outcome == "refused") {
				t.Fatalf("error %v, want %s", err, entry.Outcome)
			}
		})
	}
}
