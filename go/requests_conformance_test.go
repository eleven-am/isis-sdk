package isis

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const vectorResource = "https://api.example.test"

var challengedScope = regexp.MustCompile(` scope="([^"]*)"`)

type tokenResponseCase struct {
	Name       string  `json:"name"`
	TokenType  *string `json:"tokenType"`
	Expected   string  `json:"expected"`
	Normalised string  `json:"normalised"`
}

type tokenRequestCase struct {
	Name            string            `json:"name"`
	ClaimSet        string            `json:"claimSet"`
	Grant           string            `json:"grant"`
	Resource        string            `json:"resource"`
	Scopes          []string          `json:"scopes"`
	OmitResource    bool              `json:"omitResource"`
	TokenParameters map[string]string `json:"tokenParameters"`
	Expected        struct {
		Form  map[string]string `json:"form"`
		Error string            `json:"error"`
	} `json:"expected"`
}

type challengeCase struct {
	Name         string     `json:"name"`
	Requirements [][]string `json:"requirements"`
	Granted      []string   `json:"granted"`
	Expected     struct {
		Status int    `json:"status"`
		Scope  string `json:"scope"`
	} `json:"expected"`
}

type logoutCase struct {
	Name     string `json:"name"`
	Profile  string `json:"profile"`
	Token    string `json:"token"`
	VerifyAt int64  `json:"verifyAt"`
	Expected string `json:"expected"`
}

func scriptedIssuer(t *testing.T, profile Profile, script scriptedTransport) *Issuer {
	t.Helper()
	issuer, err := NewIssuer(IssuerMetadata{
		Issuer:                "https://idp.example.test",
		JWKSURI:               "https://idp.example.test/jwks",
		TokenEndpoint:         "https://idp.example.test/token",
		IntrospectionEndpoint: "https://idp.example.test/introspect",
	}, WithHTTPClient(&http.Client{Transport: script}), WithProfile(profile))
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func TestProfileVectorsRefuseUnusableTokenTypes(t *testing.T) {
	for _, entry := range readProfileVectors[[]tokenResponseCase](t, "token-response.json") {
		t.Run(entry.Name, func(t *testing.T) {
			issuer := scriptedIssuer(t, ProfileIsis(), func(*http.Request) (int, any) {
				body := map[string]any{"access_token": "a"}
				if entry.TokenType != nil {
					body["token_type"] = *entry.TokenType
				}
				return http.StatusOK, body
			})
			service, err := issuer.Service(ServiceConfig{ClientID: "svc", Auth: ClientSecret("s3cret")})
			if err != nil {
				t.Fatal(err)
			}
			token, err := service.TokenSource(context.Background(), vectorResource).Token()
			if entry.Expected == "accepted" {
				if err != nil {
					t.Fatal(err)
				}
				if token.TokenType != entry.Normalised {
					t.Fatalf("token type %q, want %q", token.TokenType, entry.Normalised)
				}
				return
			}
			var failure *OAuthError
			if !errors.As(err, &failure) || failure.Code != entry.Expected || failure.Status != http.StatusOK {
				t.Fatalf("error %v, want %s", err, entry.Expected)
			}
		})
	}
}

func TestProfileVectorsShapeTokenRequests(t *testing.T) {
	for _, entry := range readProfileVectors[[]tokenRequestCase](t, "token-request.json") {
		t.Run(entry.Name, func(t *testing.T) {
			var sent url.Values
			issuer := scriptedIssuer(t, flowProfile(t, entry.ClaimSet), func(request *http.Request) (int, any) {
				if err := request.ParseForm(); err != nil {
					t.Error(err)
				}
				sent = request.PostForm
				return http.StatusOK, map[string]any{"access_token": "a", "token_type": "Bearer"}
			})
			service, err := issuer.Service(ServiceConfig{ClientID: "svc", Auth: ClientSecret("s3cret"), OmitResource: entry.OmitResource, TokenParameters: entry.TokenParameters})
			if entry.Expected.Error != "" {
				if err == nil {
					t.Fatal("the service was built")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch entry.Grant {
			case "client_credentials":
				_, err = service.TokenSource(context.Background(), entry.Resource, entry.Scopes...).Token()
			case "token_exchange":
				_, err = service.Exchange(context.Background(), "subject-token-1", entry.Resource, entry.Scopes...)
			default:
				t.Fatalf("unknown grant %q", entry.Grant)
			}
			if err != nil {
				t.Fatal(err)
			}
			form := map[string]string{}
			for name, values := range sent {
				if name != "client_id" && name != "client_secret" {
					form[name] = strings.Join(values, ",")
				}
			}
			if !reflect.DeepEqual(form, entry.Expected.Form) {
				t.Fatalf("form %v, want %v", form, entry.Expected.Form)
			}
		})
	}
}

func TestProfileVectorsNameTheRequiredScope(t *testing.T) {
	for _, entry := range readProfileVectors[[]challengeCase](t, "challenges.json") {
		t.Run(entry.Name, func(t *testing.T) {
			issuer := scriptedIssuer(t, flowProfile(t, "standard"), func(*http.Request) (int, any) {
				return http.StatusOK, map[string]any{"active": true, "sub": "user-1", "aud": vectorResource, "scope": strings.Join(entry.Granted, " ")}
			})
			resource, err := issuer.Resource(ResourceConfig{URI: vectorResource, Introspection: &Introspection{ClientID: "svc", Auth: ClientSecret("s3cret")}})
			if err != nil {
				t.Fatal(err)
			}
			requirements := []Requirement{}
			for _, scopes := range entry.Requirements {
				requirements = append(requirements, RequireScope(scopes...))
			}
			request := httptest.NewRequest(http.MethodGet, vectorResource, nil)
			request.Header.Set("Authorization", "Bearer opaque")
			response := httptest.NewRecorder()
			resource.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), requirements...).ServeHTTP(response, request)
			scope := ""
			if match := challengedScope.FindStringSubmatch(response.Header().Get("WWW-Authenticate")); match != nil {
				scope = match[1]
			}
			if response.Code != entry.Expected.Status || scope != entry.Expected.Scope {
				t.Fatalf("status %d scope %q, want %d %q", response.Code, scope, entry.Expected.Status, entry.Expected.Scope)
			}
		})
	}
}

func TestProfileVectorsVerifyLogoutTokens(t *testing.T) {
	definitions := readProfileVectors[map[string]profileVector](t, "profiles.json")
	for _, entry := range readProfileVectors[[]logoutCase](t, "logout.json") {
		t.Run(entry.Name, func(t *testing.T) {
			definition := definitions[entry.Profile]
			app, err := vectorIssuerFor(t, definition, entry.VerifyAt).App(AppConfig{ClientID: definition.Audience, Auth: ClientSecret("secret"), RedirectURL: "https://app.example.test/callback", StateKey: [32]byte{1}})
			if err != nil {
				t.Fatal(err)
			}
			outcome := "accepted"
			if _, err := app.verifyLogoutToken(context.Background(), entry.Token); err != nil {
				outcome = vectorErrorCode(err)
			}
			if outcome != entry.Expected {
				t.Fatalf("outcome %s, want %s", outcome, entry.Expected)
			}
		})
	}
}

func TestStandardProfileRefusesAnUnknownAssertionAudience(t *testing.T) {
	if _, err := Standard(StandardProfile{ClientAssertionAudience: "token"}); err == nil {
		t.Fatal("an unknown ClientAssertionAudience was accepted")
	}
}
