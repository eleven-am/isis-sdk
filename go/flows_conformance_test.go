package isis

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

type clientAuthCase struct {
	Name          string   `json:"name"`
	ClaimSet      string   `json:"claimSet"`
	Token         []string `json:"tokenEndpointAuthMethods"`
	Introspection []string `json:"introspectionEndpointAuthMethods"`
	Endpoint      string   `json:"endpoint"`
	Expected      string   `json:"expected"`

	ClientAssertionAudience AssertionAudience `json:"clientAssertionAudience"`
	ExpectedAudience        string            `json:"expectedAudience"`
}

type discoveryCase struct {
	Name     string   `json:"name"`
	ClaimSet string   `json:"claimSet"`
	Issuer   string   `json:"issuer"`
	OpenID   int      `json:"openidStatus"`
	OAuth    int      `json:"oauthStatus"`
	Document string   `json:"documentIssuer"`
	Requests []string `json:"requests"`
	Outcome  string   `json:"outcome"`
	SignIn   bool     `json:"signIn"`
}

type scriptedTransport func(*http.Request) (int, any)

func (script scriptedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	status, body := script(request)
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(encoded))), Request: request}, nil
}

func flowProfile(t *testing.T, claimSet string) Profile {
	t.Helper()
	if claimSet == "isis" {
		return ProfileIsis()
	}
	profile, err := Standard(StandardProfile{})
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func authenticationProfile(t *testing.T, entry clientAuthCase) Profile {
	t.Helper()
	if entry.ClaimSet == "isis" {
		return ProfileIsis()
	}
	profile, err := Standard(StandardProfile{ClientAssertionAudience: entry.ClientAssertionAudience})
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func authenticationCredential(t *testing.T, entry clientAuthCase) ClientAuth {
	t.Helper()
	if entry.Expected != "private_key_jwt" {
		return ClientSecret("s3cret")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return PrivateKey(key, "k1")
}

func assertionAudienceOf(t *testing.T, assertion string) string {
	t.Helper()
	segments := strings.Split(assertion, ".")
	if len(segments) != 3 {
		t.Fatalf("not a compact assertion: %d segments", len(segments))
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims clientAssertionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Audience
}

func authenticationSent(t *testing.T, entry clientAuthCase) (*http.Request, url.Values) {
	t.Helper()
	var sent *http.Request
	var form url.Values
	client := &http.Client{Transport: scriptedTransport(func(request *http.Request) (int, any) {
		sent = request
		if err := request.ParseForm(); err != nil {
			t.Error(err)
		}
		form = request.PostForm
		return http.StatusOK, map[string]any{"access_token": "a", "token_type": "Bearer", "active": false}
	})}
	issuer, err := NewIssuer(IssuerMetadata{
		Issuer:                           "https://idp.example.test",
		JWKSURI:                          "https://idp.example.test/jwks",
		TokenEndpoint:                    "https://idp.example.test/token",
		IntrospectionEndpoint:            "https://idp.example.test/introspect",
		TokenEndpointAuthMethods:         entry.Token,
		IntrospectionEndpointAuthMethods: entry.Introspection,
	}, WithHTTPClient(client), WithProfile(authenticationProfile(t, entry)))
	if err != nil {
		t.Fatal(err)
	}
	if entry.Endpoint == "token" {
		service, err := issuer.Service(ServiceConfig{ClientID: "svc", Auth: authenticationCredential(t, entry)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.TokenSource(context.Background(), "https://api.example.test").Token(); err != nil {
			t.Fatal(err)
		}
		return sent, form
	}
	resource, err := issuer.Resource(ResourceConfig{URI: "https://api.example.test", Introspection: &Introspection{ClientID: "svc", Auth: authenticationCredential(t, entry)}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodGet, "https://api.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer opaque")
	if _, err := resource.Verify(request); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("an inactive token: %v", err)
	}
	return sent, form
}

func TestProfileVectorsChooseTheClientAuthenticationMethod(t *testing.T) {
	for _, entry := range readProfileVectors[[]clientAuthCase](t, "client-auth.json") {
		t.Run(entry.Name, func(t *testing.T) {
			sent, form := authenticationSent(t, entry)
			if entry.Expected == "private_key_jwt" {
				if _, _, basic := sent.BasicAuth(); basic || form.Has("client_secret") || form.Get("client_id") != "svc" {
					t.Fatalf("a signing key sent a secret: %v", form)
				}
				if audience := assertionAudienceOf(t, form.Get("client_assertion")); audience != entry.ExpectedAudience {
					t.Fatalf("assertion audience %q, want %q", audience, entry.ExpectedAudience)
				}
				return
			}
			method := "client_secret_post"
			if _, _, basic := sent.BasicAuth(); basic {
				method = "client_secret_basic"
			}
			if method != entry.Expected {
				t.Fatalf("authenticated with %s, want %s", method, entry.Expected)
			}
			posted := form.Get("client_secret")
			if (method == "client_secret_post") != (posted == "s3cret") || form.Get("client_id") != "svc" {
				t.Fatalf("form %v does not match %s", form, method)
			}
		})
	}
}

func TestProfileVectorsDiscoverTheIssuer(t *testing.T) {
	for _, entry := range readProfileVectors[[]discoveryCase](t, "discovery.json") {
		t.Run(entry.Name, func(t *testing.T) {
			requested := []string{}
			client := &http.Client{Transport: scriptedTransport(func(request *http.Request) (int, any) {
				requested = append(requested, request.URL.String())
				status := entry.OpenID
				if strings.Contains(request.URL.Path, "oauth-authorization-server") {
					status = entry.OAuth
				}
				return status, map[string]any{
					"issuer":                 entry.Document,
					"jwks_uri":               "https://idp.example.test/jwks",
					"token_endpoint":         "https://idp.example.test/token",
					"authorization_endpoint": "https://idp.example.test/authorize",
				}
			})}
			issuer, err := Discover(context.Background(), entry.Issuer, WithHTTPClient(client), WithProfile(flowProfile(t, entry.ClaimSet)))
			outcome := "discovered"
			switch {
			case errors.Is(err, ErrIssuerMismatch):
				outcome = "issuer_mismatch"
			case err != nil:
				outcome = "failed"
			}
			if outcome != entry.Outcome {
				t.Fatalf("outcome %s (%v), want %s", outcome, err, entry.Outcome)
			}
			if !reflect.DeepEqual(requested, entry.Requests) {
				t.Fatalf("requests %v, want %v", requested, entry.Requests)
			}
			if err != nil {
				return
			}
			_, err = issuer.App(AppConfig{ClientID: "web", Auth: ClientSecret("s3cret"), RedirectURL: "https://app.example.test/callback", StateKey: [32]byte{1}})
			if (err == nil) != entry.SignIn {
				t.Fatalf("sign-in available: %v, want %v (%v)", err == nil, entry.SignIn, err)
			}
		})
	}
}

func TestStandardIssuerAdvertisingNoAcceptedAlgorithmIsRefused(t *testing.T) {
	metadata := IssuerMetadata{Issuer: "https://idp.example.test", JWKSURI: "https://idp.example.test/jwks", SigningAlgorithms: []string{"HS256", "none"}}
	if _, err := NewIssuer(metadata, WithProfile(flowProfile(t, "standard"))); err == nil {
		t.Fatal("an issuer that only advertises symmetric and unsecured algorithms was accepted")
	}
	if _, err := NewIssuer(metadata); err != nil {
		t.Fatalf("the isis profile depends on advertised algorithms: %v", err)
	}
}
