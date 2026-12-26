package isis_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const wantMetadata = `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"`

func oauthCaller() isis.Caller {
	return isis.Caller{Subject: "user-1", Kind: isis.SubjectUser, ClientID: "mobile", Scopes: []string{"read"}, Groups: []string{"staff"}, Actor: "gateway"}
}

func bearerRequest(token string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, resourceURI+"/things", nil)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return request
}

func newResource(t *testing.T, w world) *isis.Resource {
	t.Helper()
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI})
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func TestResourceChallengesAnonymousRequestsWithMetadata(t *testing.T) {
	w := newWorld(t)
	called := false
	recorder := serve(newResource(t, w).Middleware(passthrough(&called)), bearerRequest(""))
	if recorder.Code != http.StatusUnauthorized || called {
		t.Fatalf("status %d", recorder.Code)
	}
	if got := recorder.Header().Get("WWW-Authenticate"); got != "Bearer "+wantMetadata {
		t.Fatalf("challenge %q", got)
	}
}

func TestResourceRejectsInvalidTokensWithInvalidTokenChallenge(t *testing.T) {
	w := newWorld(t)
	wrongAudience := w.fake.AccessToken(isistest.AccessToken{Resource: "https://other.example.com", Caller: oauthCaller()})
	for name, token := range map[string]string{"garbage": "garbage", "wrong audience": wrongAudience, "assertion type": w.fake.AssertionFor(resourceURI, oauthCaller())} {
		t.Run(name, func(t *testing.T) {
			called := false
			recorder := serve(newResource(t, w).Middleware(passthrough(&called)), bearerRequest(token))
			want := `Bearer error="invalid_token", ` + wantMetadata
			if recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") != want || called {
				t.Fatalf("status %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func TestResourceRefusesMissingScopeWithInsufficientScope(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	called := false
	recorder := serve(newResource(t, w).Middleware(passthrough(&called), isis.RequireScope("read", "admin")), bearerRequest(token))
	want := `Bearer error="insufficient_scope", scope="read admin", ` + wantMetadata
	if recorder.Code != http.StatusForbidden || recorder.Header().Get("WWW-Authenticate") != want || called {
		t.Fatalf("status %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}
}

func TestResourceAdmitsValidTokenAndExposesCaller(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	var seen isis.Caller
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		seen, _ = isis.CallerFrom(request.Context())
	})
	recorder := serve(newResource(t, w).Middleware(next, isis.RequireScope("read")), bearerRequest(token))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d", recorder.Code)
	}
	if seen.Subject != "user-1" || seen.Credential != isis.CredentialOAuth || seen.ClientID != "mobile" || seen.Actor != "gateway" || !seen.HasScope("read") || seen.TokenID == "" || seen.Expires.IsZero() {
		t.Fatalf("caller wrong: %+v", seen)
	}
}

func TestResourceRefusesSenderConstrainedTokensWithoutAProof(t *testing.T) {
	w := newWorld(t)
	bound := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller(), Thumbprint: "thumbprint"})
	resource := newResource(t, w)
	if _, err := resource.Verify(bearerRequest(bound)); !errors.Is(err, isis.ErrSenderConstrained) {
		t.Fatalf("bound token accepted as a bearer token: %v", err)
	}
	request := bearerRequest("")
	request.Header.Set("Authorization", "DPoP "+bound)
	if _, err := resource.Verify(request); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("DPoP scheme accepted without a proof: %v", err)
	}
}

func introspectingResource(t *testing.T, w world, response func(token string) map[string]any) *isis.Resource {
	t.Helper()
	w.fake.RegisterClient(isistest.Client{ID: "api", Secret: "api-secret"})
	w.fake.SetIntrospection(response)
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI, Introspection: &isis.Introspection{ClientID: "api", Auth: isis.ClientSecret("api-secret")}})
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func TestIntrospectionRunsOnEveryRequestAndInactiveMeansUnauthorized(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	active := true
	resource := introspectingResource(t, w, func(string) map[string]any {
		if !active {
			return map[string]any{"active": false}
		}
		return map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "client_id": "mobile", "scope": "read narrowed", "subject_type": "user", "groups": []string{"ops"}}
	})
	caller, err := resource.Verify(bearerRequest(token))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.HasScope("narrowed") || caller.Groups[0] != "ops" {
		t.Fatalf("introspection must be authoritative: %+v", caller)
	}
	active = false
	called := false
	recorder := serve(resource.Middleware(passthrough(&called)), bearerRequest(token))
	if recorder.Code != http.StatusUnauthorized || called {
		t.Fatalf("revoked token admitted: %d", recorder.Code)
	}
	introspections := 0
	for _, request := range w.fake.Requests() {
		if request.Form.Get("token") == token {
			introspections++
		}
	}
	if introspections != 2 {
		t.Fatalf("expected an introspection per request, saw %d", introspections)
	}
}

func TestIntrospectionOutageIsServiceUnavailable(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	w.fake.RegisterClient(isistest.Client{ID: "api", Secret: "api-secret"})
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI, Introspection: &isis.Introspection{ClientID: "api", Auth: isis.ClientSecret("not-the-secret")}})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	recorder := serve(resource.Middleware(passthrough(&called)), bearerRequest(token))
	if recorder.Code != http.StatusServiceUnavailable || called {
		t.Fatalf("status %d", recorder.Code)
	}
}

func TestResourceRequiresAnAbsoluteURI(t *testing.T) {
	w := newWorld(t)
	if _, err := w.issuer.Resource(isis.ResourceConfig{URI: "api/v1"}); err == nil {
		t.Fatal("relative resource URI accepted")
	}
}

func TestParseChallengeReadsStepUpRequirements(t *testing.T) {
	header := http.Header{}
	header.Add("WWW-Authenticate", `Basic realm="x"`)
	header.Add("WWW-Authenticate", `Bearer error="insufficient_user_authentication", error_description="A fresh sign-in, please", max_age="300", acr_values="phr other", `+wantMetadata)
	failure := isis.ParseChallenge(header)
	if failure == nil || failure.Code != "insufficient_user_authentication" || failure.Description != "A fresh sign-in, please" || failure.MaxAge != 5*time.Minute || len(failure.ACRValues) != 2 || failure.ACRValues[0] != "phr" {
		t.Fatalf("challenge parsed wrong: %+v", failure)
	}
	if isis.ParseChallenge(http.Header{}) != nil {
		t.Fatal("an absent challenge must parse to nil")
	}
}

func tokenClaimsWithout(w world, tokenType string, audience string, names ...string) string {
	claims := w.fake.StandardClaims(audience, time.Hour)
	claims["sub"], claims["subject_type"], claims["credential"], claims["client_id"] = "user-1", "user", "session", "web"
	if tokenType == isistest.TypeAssertion {
		claims["htm"], claims["htu"] = "GET", audience+"/"
	}
	for _, name := range names {
		delete(claims, name)
	}
	return w.fake.Sign(tokenType, claims)
}

func TestAssertionWithoutSubjectTypeOrCredentialIsMalformed(t *testing.T) {
	w := newWorld(t)
	for _, missing := range []string{"subject_type", "credential"} {
		_, err := gateOf(t, w.issuer, origin).Verify(gateRequest(tokenClaimsWithout(w, isistest.TypeAssertion, origin, missing)))
		if !errors.Is(err, isis.ErrMalformed) {
			t.Errorf("assertion without %s: %v", missing, err)
		}
	}
}

func TestAccessTokenWithoutSubjectTypeIsMalformedButWithoutCredentialIsOAuth(t *testing.T) {
	w := newWorld(t)
	resource := newResource(t, w)
	if _, err := resource.Verify(bearerRequest(tokenClaimsWithout(w, isistest.TypeAccessToken, resourceURI, "subject_type"))); !errors.Is(err, isis.ErrMalformed) {
		t.Fatalf("access token without subject_type: %v", err)
	}
	caller, err := resource.Verify(bearerRequest(tokenClaimsWithout(w, isistest.TypeAccessToken, resourceURI, "credential")))
	if err != nil || caller.Credential != isis.CredentialOAuth {
		t.Fatalf("access token without credential: %+v %v", caller, err)
	}
}

func TestIntrospectionWithoutSubjectTypeIsMalformed(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	resource := introspectingResource(t, w, func(string) map[string]any {
		return map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "client_id": "mobile", "scope": "read"}
	})
	if _, err := resource.Verify(bearerRequest(token)); !errors.Is(err, isis.ErrMalformed) {
		t.Fatalf("introspection without subject_type: %v", err)
	}
}

func TestIntrospectionIssuerMismatchIsAnIssuerMismatch(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	resource := introspectingResource(t, w, func(string) map[string]any {
		return map[string]any{"active": true, "iss": "https://other.example", "aud": []string{resourceURI}, "sub": "user-1", "subject_type": "user"}
	})
	_, err := resource.Verify(bearerRequest(token))
	if !errors.Is(err, isis.ErrIssuerMismatch) || !errors.Is(err, isis.ErrInvalidToken) || errors.Is(err, isis.ErrAudience) {
		t.Fatalf("expected ErrIssuerMismatch wrapped in ErrInvalidToken, got %v", err)
	}
}

func TestResourceAndGateNormaliseTheirAddressTheSameWay(t *testing.T) {
	w := newWorld(t)
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: "HTTPS://API.Example.com:443/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resource.Verify(bearerRequest(w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()}))); err != nil {
		t.Fatalf("resource address was not canonicalised: %v", err)
	}
	gate := gateOf(t, w.issuer, "HTTPS://App.Example.com:443/")
	if _, err := gate.Verify(gateRequest(w.fake.AssertionFor(origin, userCaller()))); err != nil {
		t.Fatalf("gate origin was not canonicalised: %v", err)
	}
}

func TestIntrospectionDoesNotFollowRedirects(t *testing.T) {
	sink, requests := countingSink(t)
	redirector := redirectingTo(t, http.StatusTemporaryRedirect, sink.URL)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{Issuer: redirector.URL, JWKSURI: redirector.URL + "/jwks", IntrospectionEndpoint: redirector.URL + "/introspect"}, isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	resource, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI, Introspection: &isis.Introspection{ClientID: "api", Auth: isis.ClientSecret("api-secret")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resource.Verify(bearerRequest("opaque-token")); !errors.Is(err, isis.ErrIntrospectionUnavailable) {
		t.Fatalf("expected ErrIntrospectionUnavailable, got %v", err)
	}
	if seen := requests.Load(); seen != 0 {
		t.Fatalf("%d requests reached the redirect target", seen)
	}
}

func TestRequireAnyScopeMetByOneScopeAndChallengeNamesTheFirst(t *testing.T) {
	w := newWorld(t)
	requirement := isis.RequireAnyScope("read", "admin")
	if !requirement.IsMetBy(isis.Caller{Scopes: []string{"admin"}}) || requirement.IsMetBy(isis.Caller{Scopes: []string{"write"}}) || requirement.IsMetBy(isis.Caller{}) {
		t.Fatal("any-of requirement evaluated wrongly")
	}
	if isis.RequireAnyScope().IsMetBy(isis.Caller{Scopes: []string{"read"}}) {
		t.Fatal("an any-of requirement with no scope was met")
	}
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	called := false
	recorder := serve(newResource(t, w).Middleware(passthrough(&called), isis.RequireAnyScope("billing", "admin")), bearerRequest(token))
	want := `Bearer error="insufficient_scope", scope="billing", ` + wantMetadata
	if recorder.Code != http.StatusForbidden || recorder.Header().Get("WWW-Authenticate") != want || called {
		t.Fatalf("status %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}
	recorder = serve(newResource(t, w).Middleware(passthrough(&called), isis.RequireAnyScope("billing", "read")), bearerRequest(token))
	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf("any-of admission: status %d", recorder.Code)
	}
}
