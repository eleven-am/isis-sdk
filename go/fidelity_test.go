package isis_test

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
	jose "github.com/go-jose/go-jose/v4"
)

func payloadOf(t *testing.T, token string) map[string]any {
	t.Helper()
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		t.Fatalf("not a compact token: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestFakeOmitsEmptyClaimsTheWayIsisDoes(t *testing.T) {
	w := newWorld(t)
	bare := isis.Caller{Subject: "user-1", Kind: isis.SubjectUser, Credential: isis.CredentialOAuth}
	claims := payloadOf(t, w.fake.AssertionFor(origin, bare))
	for _, name := range []string{"client_id", "scope", "email", "email_verified", "name", "groups"} {
		if _, present := claims[name]; present {
			t.Errorf("claim %q is present although it is empty", name)
		}
	}
	withEmptyGroups := bare
	withEmptyGroups.Groups = []string{}
	if _, present := payloadOf(t, w.fake.AssertionFor(origin, withEmptyGroups))["groups"]; present {
		t.Error("an empty groups list must be omitted")
	}
	withGroups := bare
	withGroups.Groups = []string{"staff"}
	if _, present := payloadOf(t, w.fake.AssertionFor(origin, withGroups))["groups"]; !present {
		t.Error("a non-empty groups list must be sent")
	}
}

func TestFakeAccessTokenAlwaysCarriesScopeAndGroups(t *testing.T) {
	w := newWorld(t)
	bare := isis.Caller{Subject: "user-1", Kind: isis.SubjectUser, Credential: isis.CredentialOAuth}
	claims := payloadOf(t, w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: bare}))
	if scope, present := claims["scope"]; !present || scope != "" {
		t.Errorf("scope = %v (present %v), want an empty string", scope, present)
	}
	if groups, present := claims["groups"].([]any); !present || len(groups) != 0 {
		t.Errorf("groups = %v (present %v), want an empty list", claims["groups"], present)
	}
	if _, present := claims["client_id"]; !present {
		t.Error("client_id must always be present")
	}
}

func TestFakeAssertionAlwaysCarriesEmailVerifiedForPeople(t *testing.T) {
	w := newWorld(t)
	person := isis.Caller{Subject: "user-1", Kind: isis.SubjectUser, Credential: isis.CredentialSession, Person: &isis.Person{Email: "ada@example.com"}}
	claims := payloadOf(t, w.fake.AssertionFor(origin, person))
	if verified, present := claims["email_verified"]; !present || verified != false {
		t.Errorf("email_verified = %v (present %v), want false", verified, present)
	}
	noEmail := person
	noEmail.Person = &isis.Person{Name: "Ada"}
	claims = payloadOf(t, w.fake.AssertionFor(origin, noEmail))
	if _, present := claims["email"]; present {
		t.Error("an empty email must be omitted")
	}
	if _, present := claims["email_verified"]; !present {
		t.Error("email_verified must be sent for every person")
	}
}

func TestFakeServiceTokenSubjectIsTheServiceID(t *testing.T) {
	w := newWorld(t)
	w.fake.RegisterClient(isistest.Client{ID: "svc_abc123", Secret: "s3cret"})
	service, err := w.issuer.Service(isis.ServiceConfig{ClientID: "svc_abc123", Auth: isis.ClientSecret("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.TokenSource(t.Context(), resourceURI, "read").Token()
	if err != nil {
		t.Fatal(err)
	}
	claims := payloadOf(t, token.AccessToken)
	if claims["sub"] != "abc123" || claims["client_id"] != "svc_abc123" || claims["subject_type"] != "service" {
		t.Fatalf("service token claims: %v", claims)
	}
}

func TestFakeSigningKeysLookLikeIsisKeys(t *testing.T) {
	w := newWorld(t)
	response, err := w.fake.HTTPClient().Get(w.fake.URL() + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var published jose.JSONWebKeySet
	if err := json.NewDecoder(response.Body).Decode(&published); err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`^isis-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for _, key := range published.Keys {
		if bits := key.Key.(*rsa.PublicKey).N.BitLen(); bits != 3072 {
			t.Errorf("key size %d", bits)
		}
		if !pattern.MatchString(key.KeyID) {
			t.Errorf("kid %q", key.KeyID)
		}
	}
}

func TestFakeIDTokenClaimsFollowTheGrantedScopes(t *testing.T) {
	cases := map[string]struct {
		scopes  []string
		present []string
		absent  []string
	}{
		"profile": {[]string{"profile"}, []string{"name", "given_name", "family_name"}, []string{"email", "email_verified", "groups"}},
		"email":   {[]string{"email"}, []string{"email", "email_verified"}, []string{"name", "given_name", "groups"}},
		"groups":  {[]string{"groups"}, []string{"groups"}, []string{"email", "name"}},
		"none":    {nil, nil, []string{"email", "name", "groups", "given_name"}},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.fake.RegisterClient(isistest.Client{ID: "web", Secret: "s3cret", RedirectURI: redirectURL})
			app, err := w.issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, Scopes: test.scopes, StateKey: [32]byte{1}})
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			if err := app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "/login", nil), isis.SignIn{}); err != nil {
				t.Fatal(err)
			}
			location := recorder.Result().Header.Get("Location")
			if _, err := url.Parse(location); err != nil {
				t.Fatal(err)
			}
			signedIn, err := app.Complete(httptest.NewRecorder(), callback(w.fake.Authorize(location, ada), recorder.Result().Cookies()[0]))
			if err != nil {
				t.Fatal(err)
			}
			claims := payloadOf(t, signedIn.IDToken)
			for _, claim := range test.present {
				if _, found := claims[claim]; !found {
					t.Errorf("claim %q missing", claim)
				}
			}
			for _, claim := range test.absent {
				if _, found := claims[claim]; found {
					t.Errorf("claim %q present without its scope", claim)
				}
			}
		})
	}
}
