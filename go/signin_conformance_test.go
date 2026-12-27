package isis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	signInExampleIssuer   = "https://idp.example.test"
	signInExampleRedirect = "https://app.example.test/callback"
)

type signInTransport func(*http.Request) (*http.Response, error)

func (transport signInTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func signInReply(status int, header http.Header, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func publishedKeys(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "profiles", "v1", "jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func signInApp(t *testing.T, metadata IssuerMetadata, clientID string, settings ...Option) *App {
	t.Helper()
	issuer, err := NewIssuer(metadata, settings...)
	if err != nil {
		t.Fatal(err)
	}
	app, err := issuer.App(AppConfig{ClientID: clientID, Auth: ClientSecret("secret"), RedirectURL: signInExampleRedirect, StateKey: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

type authorizationCase struct {
	Name                  string            `json:"name"`
	ClaimSet              string            `json:"claimSet"`
	AuthorizationEndpoint string            `json:"authorizationEndpoint"`
	EndSessionEndpoint    string            `json:"endSessionEndpoint"`
	Parameters            map[string]string `json:"parameters"`
	SignOut               struct {
		IDToken            string `json:"idToken"`
		PostLogoutRedirect string `json:"postLogoutRedirect"`
		State              string `json:"state"`
	} `json:"signOut"`
	Expected struct {
		AuthorizationQuery map[string]string `json:"authorizationQuery"`
		EndSessionQuery    map[string]string `json:"endSessionQuery"`
		Error              string            `json:"error"`
	} `json:"expected"`
}

func requireQueryMembers(t *testing.T, location string, want map[string]string) {
	t.Helper()
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	for name, values := range query {
		if len(values) != 1 {
			t.Errorf("%s appears %d times in %s", name, len(values), location)
		}
	}
	for name, value := range want {
		if query.Get(name) != value {
			t.Errorf("%s = %q, want %q in %s", name, query.Get(name), value, location)
		}
	}
}

func TestProfileVectorsBuildTheAuthorizationAndSignOutURLs(t *testing.T) {
	for _, entry := range readProfileVectors[[]authorizationCase](t, "authorization.json") {
		t.Run(entry.Name, func(t *testing.T) {
			definition := profileVector{ClaimSet: entry.ClaimSet}
			app := signInApp(t, IssuerMetadata{
				Issuer:                signInExampleIssuer,
				JWKSURI:               signInExampleIssuer + "/jwks",
				TokenEndpoint:         signInExampleIssuer + "/token",
				AuthorizationEndpoint: entry.AuthorizationEndpoint,
				EndSessionEndpoint:    entry.EndSessionEndpoint,
			}, "web", WithProfile(vectorProfile(t, definition)))
			recorder := httptest.NewRecorder()
			err := app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "https://app.example.test/login", nil), SignIn{Parameters: entry.Parameters})
			if entry.Expected.Error != "" {
				if !errors.Is(err, ErrReservedParameter) || len(recorder.Result().Cookies()) != 0 {
					t.Fatalf("expected a reserved parameter refusal without a cookie, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireQueryMembers(t, recorder.Result().Header.Get("Location"), entry.Expected.AuthorizationQuery)
			signOut, err := app.SignOutURL(entry.SignOut.IDToken, entry.SignOut.PostLogoutRedirect, entry.SignOut.State)
			if err != nil {
				t.Fatal(err)
			}
			requireQueryMembers(t, signOut, entry.Expected.EndSessionQuery)
		})
	}
}

type refreshVector struct {
	Name            string `json:"name"`
	Profile         string `json:"profile"`
	ExpectedSubject string `json:"expectedSubject"`
	IDToken         string `json:"idToken"`
	AccessToken     string `json:"accessToken"`
	VerifyAt        int64  `json:"verifyAt"`
	Expected        string `json:"expected"`
}

func TestProfileVectorsVerifyTheRefreshedIDToken(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	keys := publishedKeys(t)
	for _, entry := range readProfileVectors[[]refreshVector](t, "refresh.json") {
		t.Run(entry.Name, func(t *testing.T) {
			definition := definitions[entry.Profile]
			response := map[string]string{"access_token": "access", "token_type": "Bearer", "scope": "openid"}
			if entry.AccessToken != "" {
				response["access_token"] = entry.AccessToken
			}
			if entry.IDToken != "" {
				response["id_token"] = entry.IDToken
			}
			body, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: signInTransport(func(request *http.Request) (*http.Response, error) {
				header := http.Header{"Content-Type": {"application/json"}}
				if request.URL.Path == "/jwks" {
					return signInReply(http.StatusOK, header, keys), nil
				}
				return signInReply(http.StatusOK, header, string(body)), nil
			})}
			app := signInApp(t, IssuerMetadata{
				Issuer:                definition.Issuer,
				JWKSURI:               signInExampleIssuer + "/jwks",
				TokenEndpoint:         signInExampleIssuer + "/token",
				AuthorizationEndpoint: signInExampleIssuer + "/authorize",
			}, definition.Audience, WithHTTPClient(client), WithProfile(vectorProfile(t, definition)), WithLeeway(vectorLeeway), WithClock(func() time.Time { return time.Unix(entry.VerifyAt, 0) }))
			refreshed, err := app.Refresh(context.Background(), "refresh", entry.ExpectedSubject)
			if entry.Expected != "accepted" {
				if err == nil {
					t.Fatal("the refresh response was accepted")
				}
				if entry.Expected == "subject_mismatch" {
					if !errors.Is(err, ErrSubjectMismatch) {
						t.Fatalf("expected a subject mismatch, got %v", err)
					}
					return
				}
				if got := vectorErrorCode(err); got != entry.Expected || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("refused as %s (%v), want %s", got, err, entry.Expected)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if refreshed.Extra("id_token") != nil || refreshed.Extra("scope") != "openid" || refreshed.RefreshToken != "refresh" {
				t.Fatalf("unexpected refresh result %+v, id_token %v", refreshed, refreshed.Extra("id_token"))
			}
		})
	}
}

type userInfoVector struct {
	Name            string `json:"name"`
	Profile         string `json:"profile"`
	ExpectedSubject string `json:"expectedSubject"`
	Status          int    `json:"status"`
	ContentType     string `json:"contentType"`
	WWWAuthenticate string `json:"wwwAuthenticate"`
	Body            string `json:"body"`
	Expected        struct {
		Subject      string       `json:"subject"`
		Person       *vectorHuman `json:"person"`
		Groups       []string     `json:"groups"`
		GroupsStated bool         `json:"groupsStated"`
		Error        string       `json:"error"`
	} `json:"expected"`
}

func userInfoApp(t *testing.T, definition profileVector, endpoint string, transport signInTransport) *App {
	t.Helper()
	return signInApp(t, IssuerMetadata{
		Issuer:                definition.Issuer,
		JWKSURI:               signInExampleIssuer + "/jwks",
		TokenEndpoint:         signInExampleIssuer + "/token",
		AuthorizationEndpoint: signInExampleIssuer + "/authorize",
		UserInfoEndpoint:      endpoint,
	}, definition.Audience, WithHTTPClient(&http.Client{Transport: transport}), WithProfile(vectorProfile(t, definition)))
}

func TestProfileVectorsReadUserInfo(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	for _, entry := range readProfileVectors[[]userInfoVector](t, "userinfo.json") {
		t.Run(entry.Name, func(t *testing.T) {
			app := userInfoApp(t, definitions[entry.Profile], signInExampleIssuer+"/userinfo", func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodGet || request.Header.Get("Authorization") != "Bearer access" {
					t.Errorf("unexpected request %s %v", request.Method, request.Header)
				}
				header := http.Header{"Content-Type": {entry.ContentType}}
				if entry.WWWAuthenticate != "" {
					header.Set("WWW-Authenticate", entry.WWWAuthenticate)
				}
				return signInReply(entry.Status, header, entry.Body), nil
			})
			info, err := app.UserInfo(context.Background(), "access", entry.ExpectedSubject)
			var failure *OAuthError
			switch entry.Expected.Error {
			case "":
			case "subject_mismatch":
				if !errors.Is(err, ErrSubjectMismatch) {
					t.Fatalf("expected a subject mismatch, got %v", err)
				}
				return
			default:
				if !errors.As(err, &failure) || failure.Code != entry.Expected.Error || failure.Status != entry.Status {
					t.Fatalf("expected %s with status %d, got %v", entry.Expected.Error, entry.Status, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var person *vectorHuman
			if info.Person != nil {
				person = shapeOf(Caller{Person: info.Person}).Person
			}
			if info.Subject != entry.Expected.Subject || !reflect.DeepEqual(person, entry.Expected.Person) || !reflect.DeepEqual(info.Groups, entry.Expected.Groups) || info.GroupsStated != entry.Expected.GroupsStated {
				t.Fatalf("unexpected user info %+v person %+v", info, info.Person)
			}
			var raw map[string]any
			if err := info.Claims(&raw); err != nil || raw["sub"] != entry.Expected.Subject {
				t.Fatalf("raw claims %v, error %v", raw, err)
			}
		})
	}
}

func TestUserInfoNeedsAnEndpointATokenAndASubject(t *testing.T) {
	definition := readProfileVectors[map[string]profileVector](t, "profiles.json")["isis"]
	refuse := func(request *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request to %s", request.URL)
		return signInReply(http.StatusInternalServerError, http.Header{}, ""), nil
	}
	if _, err := userInfoApp(t, definition, "", refuse).UserInfo(context.Background(), "access", "user-1"); !errors.Is(err, ErrNoUserInfo) {
		t.Fatalf("expected ErrNoUserInfo, got %v", err)
	}
	app := userInfoApp(t, definition, signInExampleIssuer+"/userinfo", refuse)
	for name, arguments := range map[string][2]string{"no token": {"", "user-1"}, "no subject": {"access", ""}} {
		if _, err := app.UserInfo(context.Background(), arguments[0], arguments[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUserInfoEndpointMustUseHTTPS(t *testing.T) {
	_, err := NewIssuer(IssuerMetadata{Issuer: signInExampleIssuer, JWKSURI: signInExampleIssuer + "/jwks", UserInfoEndpoint: "http://idp.example.test/userinfo"})
	if err == nil || !strings.Contains(err.Error(), "userinfo_endpoint") {
		t.Fatalf("an insecure userinfo endpoint was accepted: %v", err)
	}
}

func TestUserInfoRefusalWithoutAChallengeUsesTheOAuthErrorBody(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	var definition profileVector
	for _, candidate := range definitions {
		definition = candidate
		break
	}
	cases := map[string]struct{ body, code string }{
		"an error body":  {`{"error":"invalid_request","error_description":"bad"}`, "invalid_request"},
		"an empty error": {`{"error":""}`, "invalid_response"},
		"no error body":  {`down`, "invalid_response"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			app := userInfoApp(t, definition, signInExampleIssuer+"/userinfo", func(*http.Request) (*http.Response, error) {
				return signInReply(http.StatusBadRequest, http.Header{"Content-Type": {"application/json"}}, test.body), nil
			})
			_, err := app.UserInfo(context.Background(), "access", "user-1")
			var failure *OAuthError
			if !errors.As(err, &failure) || failure.Code != test.code || failure.Status != http.StatusBadRequest {
				t.Fatalf("got %v, want %s with status 400", err, test.code)
			}
		})
	}
}
