package isis_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const vectorIssuer = "https://auth.example.test"

type vectorVerify struct {
	Issuer   string    `json:"iss"`
	Audience string    `json:"aud"`
	At       time.Time `json:"at"`
}

type vector struct {
	Name           string         `json:"name"`
	Token          string         `json:"token"`
	Verify         vectorVerify   `json:"verify"`
	ExpectedClaims map[string]any `json:"expected_claims"`
	Failure        string         `json:"failure"`
}

type vectorCaller struct {
	Name     string         `json:"name"`
	Audience string         `json:"audience"`
	Claims   map[string]any `json:"claims"`
}

func readVectors[T any](t *testing.T, name string) []T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "vectors", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeVectors[T](raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return decoded
}

func decodeVectors[T any](raw []byte) ([]T, error) {
	var decoded []T
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	if len(decoded) == 0 {
		return nil, errors.New("the vector file has no entries")
	}
	return decoded, nil
}

func TestEmptyVectorFilesAreRefused(t *testing.T) {
	if _, err := decodeVectors[vector]([]byte("[]")); err == nil {
		t.Fatal("an empty vector file was accepted")
	}
}

type staticIssuer struct {
	keySet []byte
}

func (static staticIssuer) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	switch request.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(recorder).Encode(map[string]string{"issuer": vectorIssuer, "jwks_uri": vectorIssuer + "/jwks.json", "token_endpoint": vectorIssuer + "/oauth2/token", "authorization_endpoint": vectorIssuer + "/oauth2/authorize"})
	case "/jwks.json":
		_, _ = recorder.Write(static.keySet)
	default:
		recorder.WriteHeader(http.StatusNotFound)
	}
	return recorder.Result(), nil
}

func vectorIssuerAt(t *testing.T, at time.Time, options ...isis.Option) *isis.Issuer {
	t.Helper()
	keySet, err := os.ReadFile(filepath.Join("..", "spec", "vectors", "v1", "jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	options = append([]isis.Option{
		isis.WithHTTPClient(&http.Client{Transport: staticIssuer{keySet: keySet}}),
		isis.WithClock(func() time.Time { return at }),
	}, options...)
	issuer, err := isis.Discover(context.Background(), vectorIssuer, options...)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func stringsOf(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, item.(string))
	}
	return result
}

func text(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return value
}

func expectedCaller(claims map[string]any, fallback isis.Credential) isis.Caller {
	caller := isis.Caller{
		Subject:    text(claims, "sub"),
		Kind:       isis.SubjectKind(text(claims, "subject_type")),
		Credential: isis.Credential(text(claims, "credential")),
		ClientID:   text(claims, "client_id"),
		Scopes:     strings.Fields(text(claims, "scope")),
		Groups:     stringsOf(claims["groups"]),
		TokenID:    text(claims, "jti"),
	}
	_, caller.GroupsStated = claims["groups"]
	if caller.Credential == "" {
		caller.Credential = fallback
	}
	if expiry, present := claims["exp"].(float64); present {
		caller.Expires = time.Unix(int64(expiry), 0)
	}
	if deadline, present := claims["credential_exp"].(float64); present {
		caller.CredentialExpires = time.Unix(int64(deadline), 0)
	}
	if actor, present := claims["act"].(map[string]any); present {
		caller.Actor = text(actor, "sub")
	}
	caller.ACR = text(claims, "acr")
	if authTime, present := claims["auth_time"].(float64); present {
		caller.AuthTime = time.Unix(int64(authTime), 0)
	}
	if caller.Kind == isis.SubjectService {
		caller.Service = &isis.Service{Name: text(claims, "service_name"), Slug: text(claims, "service_slug"), OwnerID: text(claims, "owner_id")}
		return caller
	}
	verified, _ := claims["email_verified"].(bool)
	person := isis.Person{Email: text(claims, "email"), EmailVerified: verified, Name: text(claims, "name"), GivenName: text(claims, "given_name"), FamilyName: text(claims, "family_name"), Picture: text(claims, "picture")}
	if person != (isis.Person{}) {
		caller.Person = &person
	}
	return caller
}

func exportedFields(caller isis.Caller) isis.Caller {
	var copied isis.Caller
	source, target := reflect.ValueOf(caller), reflect.ValueOf(&copied).Elem()
	for position := range source.NumField() {
		if source.Type().Field(position).IsExported() {
			target.Field(position).Set(source.Field(position))
		}
	}
	return copied
}

func requireSameCaller(t *testing.T, got isis.Caller, want isis.Caller, token string) {
	t.Helper()
	var raw map[string]any
	if err := got.Claims(&raw); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(raw, payloadOf(t, token)) {
		t.Fatalf("raw claims mismatch: %v", raw)
	}
	got = exportedFields(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("caller mismatch\n got  %+v\n want %+v", got, want)
	}
}

// vectorRequestPath is the path the assertion vectors' htu claim is bound to.
const vectorRequestPath = "/library"

func gateAt(t *testing.T, entry vector) (isis.Caller, error) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, entry.Verify.Audience+vectorRequestPath, nil)
	request.Header.Set("X-Isis-Assertion", entry.Token)
	return gateOf(t, vectorIssuerAt(t, entry.Verify.At), entry.Verify.Audience).Verify(request)
}

func TestConformanceAssertionsDecodeToTheDeclaredCallers(t *testing.T) {
	callers := map[string]vectorCaller{}
	for _, entry := range readVectors[vectorCaller](t, "callers.json") {
		callers[entry.Name] = entry
	}
	for _, entry := range readVectors[vector](t, "assertion_positive.json") {
		t.Run(entry.Name, func(t *testing.T) {
			declared, found := callers[entry.Name]
			if !found || declared.Audience != entry.Verify.Audience {
				t.Fatalf("no declared caller for %s", entry.Name)
			}
			got, err := gateAt(t, entry)
			if err != nil {
				t.Fatal(err)
			}
			want := expectedCaller(declared.Claims, isis.CredentialSession)
			want.TokenID, want.Expires = text(entry.ExpectedClaims, "jti"), expectedCaller(entry.ExpectedClaims, "").Expires
			requireSameCaller(t, got, want, entry.Token)
		})
	}
}

func TestConformanceNegativeVectorsFailWithTheirNamedReason(t *testing.T) {
	reasons := map[string]error{
		"disallowed_alg": isis.ErrMalformed,
		"wrong_typ":      isis.ErrWrongType,
		"wrong_aud":      isis.ErrAudience,
		"expired":        isis.ErrExpired,
		"unknown_kid":    isis.ErrSignature,
		"bad_signature":  isis.ErrSignature,
	}
	for _, entry := range readVectors[vector](t, "negative.json") {
		t.Run(entry.Name, func(t *testing.T) {
			want, known := reasons[entry.Failure]
			if !known {
				t.Fatalf("unmapped failure reason %q", entry.Failure)
			}
			_, err := gateAt(t, entry)
			if !errors.Is(err, want) || !errors.Is(err, isis.ErrInvalidToken) {
				t.Fatalf("expected %v, got %v", want, err)
			}
		})
	}
}

func TestConformanceAccessTokensDecodeToTheExpectedCallers(t *testing.T) {
	for _, entry := range readVectors[vector](t, "access_token_positive.json") {
		t.Run(entry.Name, func(t *testing.T) {
			resource, err := vectorIssuerAt(t, entry.Verify.At).Resource(isis.ResourceConfig{URI: entry.Verify.Audience})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, entry.Verify.Audience, nil)
			request.Header.Set("Authorization", "Bearer "+entry.Token)
			got, err := resource.Verify(request)
			if _, bound := entry.ExpectedClaims["cnf"]; bound {
				if !errors.Is(err, isis.ErrSenderConstrained) {
					t.Fatalf("a sender-constrained token must be refused for its cnf binding, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := expectedCaller(entry.ExpectedClaims, isis.CredentialOAuth)
			requireSameCaller(t, got, want, entry.Token)
		})
	}
}

func TestConformanceLogoutTokensYieldTheirNotices(t *testing.T) {
	for _, entry := range readVectors[vector](t, "logout_token_positive.json") {
		t.Run(entry.Name, func(t *testing.T) {
			app, err := vectorIssuerAt(t, entry.Verify.At).App(isis.AppConfig{ClientID: entry.Verify.Audience, Auth: isis.ClientSecret("unused"), RedirectURL: "https://app.example.test/callback", StateKey: [32]byte{1}})
			if err != nil {
				t.Fatal(err)
			}
			var notice isis.LogoutNotice
			handler := app.BackChannelLogout(func(_ context.Context, received isis.LogoutNotice) error {
				notice = received
				return nil
			})
			request := httptest.NewRequest(http.MethodPost, "https://app.example.test/logout", strings.NewReader("logout_token="+entry.Token))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			body, _ := io.ReadAll(recorder.Body)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status %d %s", recorder.Code, body)
			}
			want := isis.LogoutNotice{Subject: text(entry.ExpectedClaims, "sub"), SessionID: text(entry.ExpectedClaims, "sid"), TokenID: text(entry.ExpectedClaims, "jti")}
			if notice != want {
				t.Fatalf("notice %+v, want %+v", notice, want)
			}
		})
	}
}

func TestCallerGroupsAreAnEmptyListWhenAbsentOrStatedEmpty(t *testing.T) {
	w := newWorld(t)
	person := isis.Caller{Subject: "user-1", Kind: isis.SubjectUser, Credential: isis.CredentialSession}
	absent := httptest.NewRequest(http.MethodGet, origin, nil)
	absent.Header.Set("X-Isis-Assertion", w.fake.AssertionFor(origin, person))
	stated := httptest.NewRequest(http.MethodGet, resourceURI, nil)
	stated.Header.Set("Authorization", "Bearer "+w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: person}))
	resource := newResource(t, w)
	for name, verify := range map[string]func() (isis.Caller, error){
		"absent":       func() (isis.Caller, error) { return gateOf(t, w.issuer, origin).Verify(absent) },
		"stated empty": func() (isis.Caller, error) { return resource.Verify(stated) },
	} {
		caller, err := verify()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if caller.Groups == nil || len(caller.Groups) != 0 {
			t.Errorf("%s: groups = %#v, want an empty list", name, caller.Groups)
		}
	}
}

type bindingVector struct {
	Origin         string `json:"origin"`
	Method         string `json:"method"`
	RequestTarget  string `json:"request_target"`
	AssertedMethod string `json:"htm"`
	Target         string `json:"htu"`
}

func TestConformanceBindingVectorsAcceptTheRequestTheyDescribe(t *testing.T) {
	for _, entry := range readVectors[bindingVector](t, "assertion_binding.json") {
		t.Run(entry.Method+" "+entry.Origin+entry.RequestTarget, func(t *testing.T) {
			w := newWorld(t)
			audience := isis.CanonicalOrigin(entry.Origin)
			assertion := w.fake.AssertionBoundTo(audience, userCaller(), entry.AssertedMethod, entry.Target)
			request := httptest.NewRequest(entry.Method, entry.RequestTarget, nil)
			request.Header.Set("X-Isis-Assertion", assertion)
			if _, err := gateOf(t, w.issuer, entry.Origin).Verify(request); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConformanceBindingMethodIsCaseSensitive(t *testing.T) {
	w := newWorld(t)
	assertion := w.fake.AssertionBoundTo(origin, userCaller(), "GET", origin+"/library")
	request := httptest.NewRequest("get", "/library", nil)
	request.Header.Set("X-Isis-Assertion", assertion)
	if _, err := gateOf(t, w.issuer, origin).Verify(request); err == nil {
		t.Fatal("a lower-case method matched an upper-case htm")
	}
}
