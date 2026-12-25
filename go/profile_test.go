package isis_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const pomeriumHeader = "X-Pomerium-Jwt-Assertion"

func newWorldWith(t *testing.T, fakeOptions []isistest.Option, options ...isis.Option) world {
	t.Helper()
	fake := isistest.NewServer(t, fakeOptions...)
	options = append([]isis.Option{isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests()}, options...)
	issuer, err := isis.Discover(context.Background(), fake.URL(), options...)
	if err != nil {
		t.Fatal(err)
	}
	return world{fake: fake, issuer: issuer}
}

func mustQuery(t *testing.T, location string) url.Values {
	t.Helper()
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

func mustStandard(t *testing.T, config isis.StandardProfile) isis.Profile {
	t.Helper()
	profile, err := isis.Standard(config)
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func pomeriumProfile(t *testing.T) isis.Profile {
	t.Helper()
	return mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"JWT"}, AssertionType: "JWT", AssertionHeader: pomeriumHeader})
}

func registerWebClient(w world) {
	w.fake.RegisterClient(isistest.Client{ID: "web", Secret: "s3cret", RedirectURI: redirectURL})
}

func webApp(t *testing.T, w world) *isis.App {
	t.Helper()
	registerWebClient(w)
	app, err := w.issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, Scopes: []string{"profile", "email", "groups"}, StateKey: [32]byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func completeSignIn(t *testing.T, w world, app *isis.App) (isis.SignedIn, error) {
	t.Helper()
	recorder := httptest.NewRecorder()
	if err := app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil), isis.SignIn{}); err != nil {
		t.Fatal(err)
	}
	cookie := recorder.Result().Cookies()[0]
	return app.Complete(httptest.NewRecorder(), callback(w.fake.Authorize(recorder.Result().Header.Get("Location"), ada), cookie))
}

func TestIsisProfileRefusesAnIDTokenWithoutASessionID(t *testing.T) {
	w := newWorldWith(t, []isistest.Option{isistest.WithoutSessionID()})
	_, err := completeSignIn(t, w, webApp(t, w))
	if !errors.Is(err, isis.ErrMalformed) {
		t.Fatalf("an isis ID token without sid was accepted: %v", err)
	}
}

func TestStandardSignInTreatsANullSessionIDAsAbsentAndIsisRefusesIt(t *testing.T) {
	standard := newWorldWith(t, []isistest.Option{isistest.WithSigningAlgorithm(isistest.AlgorithmES256), isistest.WithNullSessionID()},
		isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}})))
	signedIn, err := completeSignIn(t, standard, webApp(t, standard))
	if err != nil || signedIn.SessionID != "" || signedIn.Caller.Subject != "user-1" {
		t.Fatalf("a null sid under the standard profile: %+v, %v", signedIn, err)
	}
	native := newWorldWith(t, []isistest.Option{isistest.WithNullSessionID()})
	if _, err := completeSignIn(t, native, webApp(t, native)); !errors.Is(err, isis.ErrMalformed) {
		t.Fatalf("an isis ID token with a null sid was accepted: %v", err)
	}
}

func TestIssuerBuildsWithoutATokenEndpointAndOnlyCredentialedSurfacesRefuseIt(t *testing.T) {
	fake := isistest.NewServer(t)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{Issuer: fake.URL(), JWKSURI: fake.URL() + "/.well-known/jwks.json", AuthorizationEndpoint: fake.URL() + "/oauth2/authorize"}, isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatalf("an issuer that only verifies tokens needs no token_endpoint: %v", err)
	}
	if _, err := issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, StateKey: [32]byte{1}}); err == nil {
		t.Fatal("an App was created without a token_endpoint")
	}
	if _, err := issuer.Service(isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret")}); err == nil {
		t.Fatal("a Service was created without a token_endpoint")
	}
	if _, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI}); err != nil {
		t.Fatalf("a Resource needs no token_endpoint: %v", err)
	}
}

func TestResourceAcceptsAnOpaqueTokenThroughIntrospection(t *testing.T) {
	w := newWorld(t)
	resource := introspectingResource(t, w, func(token string) map[string]any {
		if token != "opaque-token" {
			return map[string]any{"active": false}
		}
		return map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "client_id": "mobile", "scope": "read", "subject_type": "user"}
	})
	caller, err := resource.Verify(bearerRequest("opaque-token"))
	if err != nil {
		t.Fatalf("an opaque token was refused although introspection is configured: %v", err)
	}
	if caller.Subject != "user-1" || !caller.HasScope("read") {
		t.Fatalf("introspection result not used: %+v", caller)
	}
}

func TestStandardGateReadsTheConfiguredAssertionHeader(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(pomeriumProfile(t)))
	assertion := w.fake.StandardAssertion("", "app.example.com", map[string]any{"sub": "user-1", "email": "ada@example.com"})
	request := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	request.Header.Set(pomeriumHeader, assertion)
	caller, err := gateOf(t, w.issuer, "app.example.com").Verify(request)
	if err != nil {
		t.Fatalf("the configured assertion header was ignored: %v", err)
	}
	if caller.Subject != "user-1" || caller.Credential != isis.CredentialSession || caller.Person == nil || caller.Person.Email != "ada@example.com" {
		t.Fatalf("caller wrong: %+v", caller)
	}
}

func TestStandardProfileRefusesUnsafeOrIncompleteConfiguration(t *testing.T) {
	for name, config := range map[string]isis.StandardProfile{
		"none":                    {AccessTokenTypes: []string{"JWT"}, Algorithms: []string{"none"}},
		"hmac":                    {AccessTokenTypes: []string{"JWT"}, Algorithms: []string{"HS256"}},
		"unknown":                 {AccessTokenTypes: []string{"JWT"}, Algorithms: []string{"RS999"}},
		"no access token types":   {AccessTokenTypes: []string{}},
		"empty access token type": {AccessTokenTypes: []string{"at+jwt", ""}},
		"assertion without name":  {AccessTokenTypes: []string{"JWT"}, AssertionType: "JWT"},
		"name without assertion":  {AccessTokenTypes: []string{"JWT"}, AssertionHeader: pomeriumHeader},
		"empty algorithms":        {AccessTokenTypes: []string{"JWT"}, Algorithms: []string{}},
		"empty groups claim":      {AccessTokenTypes: []string{"JWT"}, GroupsClaim: []string{}},
		"empty groups segment":    {AccessTokenTypes: []string{"JWT"}, GroupsClaim: []string{"realm_access", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := isis.Standard(config); err == nil {
				t.Fatal("the configuration was accepted")
			}
		})
	}
	if _, err := isis.Standard(isis.StandardProfile{}); err != nil {
		t.Fatal(err)
	}
}

func standardWorld(t *testing.T, accessTokenType string, fakeOptions ...isistest.Option) world {
	t.Helper()
	return newWorldWith(t, fakeOptions, isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{accessTokenType}})))
}

func plainResource(t *testing.T, w world, audience string) *isis.Resource {
	t.Helper()
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func TestStandardResourceAcceptsEachSigningAlgorithm(t *testing.T) {
	for _, algorithm := range []string{isistest.AlgorithmRS256, isistest.AlgorithmES256, isistest.AlgorithmEdDSA} {
		t.Run(algorithm, func(t *testing.T) {
			w := standardWorld(t, "at+jwt", isistest.WithSigningAlgorithm(algorithm))
			token := w.fake.StandardAccessToken("at+jwt", resourceURI, map[string]any{"sub": "user-1"})
			if _, err := plainResource(t, w, "").Verify(bearerRequest(token)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestProfilesRefuseAnAlgorithmOutsideTheirAllowlist(t *testing.T) {
	restricted := mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}, Algorithms: []string{"RS256"}})
	for name, profile := range map[string]isis.Profile{"standard": restricted, "isis": isis.ProfileIsis()} {
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, []isistest.Option{isistest.WithSigningAlgorithm(isistest.AlgorithmES256)}, isis.WithProfile(profile))
			token := w.fake.StandardAccessToken("at+jwt", resourceURI, map[string]any{"sub": "user-1", "subject_type": "user"})
			if _, err := plainResource(t, w, "").Verify(bearerRequest(token)); !errors.Is(err, isis.ErrDisallowedAlgorithm) {
				t.Fatalf("an ES256 token was not refused for its algorithm: %v", err)
			}
		})
	}
}

func TestStandardResourceReadsScopesGroupsAndKindFromStandardClaims(t *testing.T) {
	w := standardWorld(t, "JWT")
	resource := plainResource(t, w, "")
	user := w.fake.StandardAccessToken("", resourceURI, map[string]any{
		"sub": "user-1", "scp": []string{"read", "write"}, "realm_access": map[string]any{"roles": []string{"admin"}},
	})
	caller, err := resource.Verify(bearerRequest(user))
	if err != nil {
		t.Fatal(err)
	}
	if caller.Kind != isis.SubjectUser || caller.Credential != isis.CredentialOAuth || !caller.HasScope("write") || len(caller.Groups) != 0 {
		t.Fatalf("user caller wrong: %+v", caller)
	}
	service := w.fake.StandardAccessToken("", resourceURI, map[string]any{"sub": "svc-1", "client_id": "svc-1", "scope": "jobs.run", "scp": "ignored"})
	caller, err = resource.Verify(bearerRequest(service))
	if err != nil {
		t.Fatal(err)
	}
	if caller.Kind != isis.SubjectService || caller.Service == nil || len(caller.Scopes) != 1 || caller.Scopes[0] != "jobs.run" {
		t.Fatalf("service caller wrong: %+v", caller)
	}
}

func TestStandardGroupsClaimFollowsTheConfiguredPath(t *testing.T) {
	profile := mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"JWT"}, GroupsClaim: []string{"realm_access", "roles"}})
	w := newWorldWith(t, nil, isis.WithProfile(profile))
	token := w.fake.StandardAccessToken("", resourceURI, map[string]any{"sub": "user-1", "realm_access": map[string]any{"roles": []string{"admin", "user"}}})
	caller, err := plainResource(t, w, "").Verify(bearerRequest(token))
	if err != nil {
		t.Fatal(err)
	}
	if len(caller.Groups) != 2 || caller.Groups[0] != "admin" {
		t.Fatalf("groups wrong: %v", caller.Groups)
	}
}

func TestAccessTokenTypeMatchingFollowsTheProfile(t *testing.T) {
	cases := []struct {
		profileType string
		tokenType   string
		accepted    bool
	}{
		{"at+jwt", "at+jwt", true},
		{"at+jwt", "application/at+jwt", true},
		{"at+jwt", "AT+JWT", true},
		{"at+jwt", "JWT", false},
		{"at+jwt", "", false},
		{"JWT", "", true},
		{"JWT", "jwt", true},
		{"JWT", "at+jwt", false},
	}
	for _, entry := range cases {
		t.Run(entry.profileType+" accepts "+entry.tokenType, func(t *testing.T) {
			w := standardWorld(t, entry.profileType)
			token := w.fake.StandardAccessToken(entry.tokenType, resourceURI, map[string]any{"sub": "user-1"})
			_, err := plainResource(t, w, "").Verify(bearerRequest(token))
			if entry.accepted && err != nil {
				t.Fatal(err)
			}
			if !entry.accepted && !errors.Is(err, isis.ErrWrongType) {
				t.Fatalf("token type %q accepted or refused for the wrong reason: %v", entry.tokenType, err)
			}
		})
	}
}

func TestStandardResourceAcceptsOnlyAtJWTWhenNoTokenTypeIsConfigured(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(mustStandard(t, isis.StandardProfile{})))
	resource := plainResource(t, w, "")
	typed := w.fake.StandardAccessToken("at+jwt", resourceURI, map[string]any{"sub": "user-1"})
	if _, err := resource.Verify(bearerRequest(typed)); err != nil {
		t.Fatal(err)
	}
	identity := w.fake.StandardAccessToken("JWT", resourceURI, map[string]any{"sub": "user-1", "nonce": "n"})
	if _, err := resource.Verify(bearerRequest(identity)); !errors.Is(err, isis.ErrWrongType) {
		t.Fatalf("an identity token was accepted as an access token: %v", err)
	}
}

func TestStandardResourceAcceptsIdentityTokenClaimsOnceAnotherTypeIsConfigured(t *testing.T) {
	for _, types := range [][]string{{"JWT"}, {"at+jwt", "JWT"}} {
		w := newWorldWith(t, nil, isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: types})))
		derived := w.fake.StandardAccessToken("JWT", resourceURI, map[string]any{"sub": "user-1", "nonce": "n", "at_hash": "h"})
		if _, err := plainResource(t, w, "").Verify(bearerRequest(derived)); err != nil {
			t.Fatalf("%v: %v", types, err)
		}
	}
}

func TestResourceAudienceOverridesTheURI(t *testing.T) {
	w := standardWorld(t, "at+jwt")
	resource := plainResource(t, w, "api://orders")
	accepted := w.fake.StandardAccessToken("at+jwt", "api://orders", map[string]any{"sub": "user-1"})
	if _, err := resource.Verify(bearerRequest(accepted)); err != nil {
		t.Fatal(err)
	}
	refused := w.fake.StandardAccessToken("at+jwt", resourceURI, map[string]any{"sub": "user-1"})
	if _, err := resource.Verify(bearerRequest(refused)); !errors.Is(err, isis.ErrAudience) {
		t.Fatalf("the resource URI was accepted as audience: %v", err)
	}
}

func TestGateNeedsAssertionSettingsAndAnAudience(t *testing.T) {
	w := standardWorld(t, "at+jwt")
	if _, err := w.issuer.Gate("app.example.com"); err == nil {
		t.Fatal("a gate was built from a profile without assertion settings")
	}
	if _, err := newWorld(t).issuer.Gate(""); err == nil {
		t.Fatal("a gate was built without an audience")
	}
}

func TestStandardAppSignsInWithoutASessionIDAndSignsOutOnlyWhereTheIssuerAllows(t *testing.T) {
	w := newWorldWith(t, []isistest.Option{isistest.WithSigningAlgorithm(isistest.AlgorithmES256), isistest.WithoutSessionID(), isistest.OmitEndSession()},
		isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}})))
	app := webApp(t, w)
	signedIn, err := completeSignIn(t, w, app)
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.SessionID != "" || signedIn.Caller.Subject != "user-1" || signedIn.Caller.Credential != isis.CredentialSession || signedIn.Caller.Person == nil {
		t.Fatalf("sign-in result wrong: %+v", signedIn)
	}
	if _, err := app.SignOutURL(signedIn.IDToken, "", ""); !errors.Is(err, isis.ErrNoEndSession) {
		t.Fatalf("sign-out without an end_session_endpoint: %v", err)
	}
}

func TestIDTokenIssuerMustMatchExactly(t *testing.T) {
	fake := isistest.NewServer(t)
	const googleIssuer = "https://accounts.google.com"
	exchange := make(chan string, 1)
	tokens := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(jsonOf(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": <-exchange})))
	}))
	t.Cleanup(tokens.Close)
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{
		Issuer: googleIssuer, JWKSURI: fake.URL() + "/.well-known/jwks.json", TokenEndpoint: tokens.URL, AuthorizationEndpoint: googleIssuer + "/authorize",
	}, isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests(), isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"JWT"}})))
	if err != nil {
		t.Fatal(err)
	}
	app, err := issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, StateKey: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	signInWith := func(tokenIssuer string) error {
		recorder := httptest.NewRecorder()
		if err := app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil), isis.SignIn{}); err != nil {
			t.Fatal(err)
		}
		location := recorder.Result().Header.Get("Location")
		query := mustQuery(t, location)
		claims := fake.StandardClaims("web", 0)
		claims["iss"], claims["sub"], claims["nonce"] = tokenIssuer, "user-1", query.Get("nonce")
		exchange <- fake.Sign("JWT", claims)
		_, err := app.Complete(httptest.NewRecorder(), callback(redirectURL+"?code=c&state="+query.Get("state"), recorder.Result().Cookies()[0]))
		return err
	}
	if err := signInWith("accounts.google.com"); !errors.Is(err, isis.ErrIssuerMismatch) {
		t.Fatalf("the scheme-less Google issuer was tolerated: %v", err)
	}
	if err := signInWith(googleIssuer); err != nil {
		t.Fatal(err)
	}
}

func TestIntrospectedOpaqueTokenKeepsItsBindingAndAudienceRules(t *testing.T) {
	w := newWorld(t)
	active := func(extra map[string]any) func(string) map[string]any {
		return func(string) map[string]any {
			response := map[string]any{"active": true, "iss": w.fake.URL(), "aud": resourceURI, "sub": "user-1", "subject_type": "user"}
			for name, value := range extra {
				response[name] = value
			}
			return response
		}
	}
	bound := introspectingResource(t, w, active(map[string]any{"token_type": "DPoP", "cnf": map[string]any{"jkt": "thumbprint"}}))
	if _, err := bound.Verify(bearerRequest("opaque")); !errors.Is(err, isis.ErrSenderConstrained) {
		t.Fatalf("a bound opaque token was accepted as Bearer: %v", err)
	}
	other := introspectingResource(t, w, active(map[string]any{"aud": "https://other.example.test"}))
	if _, err := other.Verify(bearerRequest("opaque")); !errors.Is(err, isis.ErrAudience) {
		t.Fatalf("an opaque token for another audience was accepted: %v", err)
	}
	plain := introspectingResource(t, w, active(nil))
	if _, err := plain.Verify(bearerRequest("opaque")); err != nil {
		t.Fatalf("a string aud was refused: %v", err)
	}
}

func TestEndpointsMustUseHTTPSUnlessInsecureRequestsAreAllowed(t *testing.T) {
	complete := isis.IssuerMetadata{Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks"}
	for name, change := range map[string]func(*isis.IssuerMetadata){
		"issuer":                 func(metadata *isis.IssuerMetadata) { metadata.Issuer = "http://auth.example.test" },
		"jwks_uri":               func(metadata *isis.IssuerMetadata) { metadata.JWKSURI = "http://auth.example.test/jwks" },
		"token_endpoint":         func(metadata *isis.IssuerMetadata) { metadata.TokenEndpoint = "http://auth.example.test/token" },
		"introspection_endpoint": func(metadata *isis.IssuerMetadata) { metadata.IntrospectionEndpoint = "http://auth.example.test/i" },
		"authorization_endpoint": func(metadata *isis.IssuerMetadata) { metadata.AuthorizationEndpoint = "http://auth.example.test/a" },
		"end_session_endpoint":   func(metadata *isis.IssuerMetadata) { metadata.EndSessionEndpoint = "http://auth.example.test/e" },
	} {
		t.Run(name, func(t *testing.T) {
			metadata := complete
			change(&metadata)
			if _, err := isis.NewIssuer(metadata); err == nil {
				t.Fatal("an insecure address was accepted")
			}
			if _, err := isis.NewIssuer(metadata, isis.WithAllowInsecureRequests()); err != nil {
				t.Fatal(err)
			}
		})
	}
	bare := isis.IssuerMetadata{Issuer: "app.example.test", JWKSURI: "https://app.example.test/jwks"}
	if _, err := isis.NewIssuer(bare, isis.WithProfile(pomeriumProfile(t))); err != nil {
		t.Fatalf("a bare-host issuer was refused under a standard profile: %v", err)
	}
	if _, err := isis.NewIssuer(bare); err == nil {
		t.Fatal("a bare-host issuer was accepted under the isis profile")
	}
}

func TestResourceRefusesAnAccessTokenCarryingANonceUnderEveryProfile(t *testing.T) {
	w := newWorld(t)
	claims := w.fake.StandardClaims(resourceURI, time.Hour)
	claims["sub"], claims["subject_type"], claims["nonce"] = "user-1", "user", "n"
	if _, err := plainResource(t, w, "").Verify(bearerRequest(w.fake.Sign("at+jwt", claims))); !errors.Is(err, isis.ErrMalformed) {
		t.Fatalf("a nonce-carrying token was accepted under the isis profile: %v", err)
	}
}

func TestStandardAppVerifiesTheAccessTokenHashForTheAlgorithmInTheTokenHeader(t *testing.T) {
	for _, algorithm := range []string{isistest.AlgorithmES256, isistest.AlgorithmEdDSA} {
		t.Run(algorithm, func(t *testing.T) {
			w := newWorldWith(t, []isistest.Option{isistest.WithSigningAlgorithm(algorithm)}, isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}})))
			if _, err := completeSignIn(t, w, webApp(t, w)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNonStringProfileClaimsAreAbsentNotMalformed(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(pomeriumProfile(t)))
	gate := gateOf(t, w.issuer, "app.example.com")
	verify := func(claims map[string]any) isis.Caller {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, origin+"/", nil)
		request.Header.Set(pomeriumHeader, w.fake.StandardAssertion("", "app.example.com", claims))
		caller, err := gate.Verify(request)
		if err != nil {
			t.Fatalf("token with claims %v refused: %v", claims, err)
		}
		return caller
	}
	odd := verify(map[string]any{"sub": "user-1", "email": 42, "name": map[string]any{"first": "Ada"}, "given_name": 7, "family_name": []string{"x"}, "picture": true})
	if odd.Person != nil && (odd.Person.Email != "" || odd.Person.Name != "" || odd.Person.GivenName != "" || odd.Person.FamilyName != "" || odd.Person.Picture != "") {
		t.Fatalf("non-string claims must be absent: %+v", odd.Person)
	}
	plain := verify(map[string]any{"sub": "user-1", "email": "ada@example.com", "name": "Ada"})
	if plain.Person == nil || plain.Person.Email != "ada@example.com" || plain.Person.Name != "Ada" {
		t.Fatalf("string claims lost: %+v", plain.Person)
	}
}
