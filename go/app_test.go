package isis_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const redirectURL = "https://app.example.com/callback"

type appWorld struct {
	world
	app *isis.App
}

func newAppWorld(t *testing.T, options ...isis.Option) appWorld {
	t.Helper()
	w := newWorld(t, options...)
	w.fake.RegisterClient(isistest.Client{ID: "web", Secret: "s3cret", RedirectURI: redirectURL})
	app, err := w.issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, Scopes: []string{"profile", "email", "groups", "offline_access"}, StateKey: [32]byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	return appWorld{world: w, app: app}
}

func (w appWorld) startSignIn(t *testing.T, signIn isis.SignIn) (location string, flowCookie *http.Cookie) {
	t.Helper()
	recorder := httptest.NewRecorder()
	if err := w.app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil), signIn); err != nil {
		t.Fatal(err)
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one cookie, got %d", len(cookies))
	}
	return recorder.Result().Header.Get("Location"), cookies[0]
}

func callback(target string, cookie *http.Cookie) *http.Request {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	return request
}

func (w appWorld) complete(t *testing.T, target string, cookie *http.Cookie) (isis.SignedIn, error) {
	t.Helper()
	return w.app.Complete(httptest.NewRecorder(), callback(target, cookie))
}

var ada = isistest.Login{Subject: "user-1", SessionID: "sid-1", Email: "ada@example.com", EmailVerified: true, Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace", Groups: []string{"staff"}}

func TestSignInSendsAuthorizationRequestAndSealedCookie(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{ReturnTo: "/dashboard", Prompt: "login", MaxAge: 300_000_000_000, ACRValues: []string{"phr"}})
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	for name, want := range map[string]string{"response_type": "code", "client_id": "web", "redirect_uri": redirectURL, "code_challenge_method": "S256", "prompt": "login", "max_age": "300", "acr_values": "phr"} {
		if query.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, query.Get(name), want)
		}
	}
	if !strings.Contains(query.Get("scope"), "openid") || query.Get("state") == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" {
		t.Errorf("incomplete authorization request: %v", query)
	}
	if cookie.Name != "__Host-isis_flow" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" {
		t.Errorf("cookie attributes wrong: %+v", cookie)
	}
	for _, secret := range []string{query.Get("state"), query.Get("nonce"), "/dashboard"} {
		if strings.Contains(cookie.Value, secret) {
			t.Errorf("cookie value is not encrypted: contains %q", secret)
		}
	}
}

func TestSignInRejectsNonLocalReturnPath(t *testing.T) {
	w := newAppWorld(t)
	for _, returnTo := range []string{"https://evil.example", "https://x", "//evil.example", "//x", `/\evil.example`, `/\x`, "/\t/evil.example", "/\n/evil.example", "/ok\\path", "/ok\x00", "dashboard"} {
		err := w.app.SignIn(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/login", nil), isis.SignIn{ReturnTo: returnTo})
		if !errors.Is(err, isis.ErrInvalidReturnTo) {
			t.Errorf("%q accepted: %v", returnTo, err)
		}
	}
}

func TestCompleteExchangesCodeAndVerifiesIDToken(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{ReturnTo: "/dashboard"})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.ReturnTo != "/dashboard" || signedIn.SessionID != "sid-1" || signedIn.IDToken == "" || signedIn.Tokens.RefreshToken == "" {
		t.Fatalf("unexpected result %+v", signedIn)
	}
	caller := signedIn.Caller
	if caller.Subject != "user-1" || caller.Credential != isis.CredentialSession || caller.ClientID != "web" || caller.Person.Email != "ada@example.com" || caller.Groups[0] != "staff" {
		t.Fatalf("caller wrong: %+v", caller)
	}
}

func TestSignInLeavesResourceScopesEmptyOnTheCaller(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if len(signedIn.Caller.Scopes) != 0 {
		t.Fatalf("Caller.Scopes holds %v after sign-in; it is reserved for resource scopes", signedIn.Caller.Scopes)
	}
	if got := strings.Join(signedIn.Scopes, " "); got != "openid profile email groups offline_access" {
		t.Fatalf("SignedIn.Scopes = %q", got)
	}
}

func TestCompleteClearsTheFlowCookie(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	recorder := httptest.NewRecorder()
	if _, err := w.app.Complete(recorder, callback(w.fake.Authorize(location, ada), cookie)); err != nil {
		t.Fatal(err)
	}
	cleared := recorder.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Fatalf("flow cookie not cleared: %+v", cleared)
	}
}

func TestCompleteKeepsTheFlowCookieUntilTheStateMatches(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	target := w.fake.Authorize(location, ada)
	forged := strings.Replace(target, "state=", "state=forged", 1)
	recorder := httptest.NewRecorder()
	if _, err := w.app.Complete(recorder, callback(forged, cookie)); !errors.Is(err, isis.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch, got %v", err)
	}
	if cookies := recorder.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("a forged callback cleared the genuine flow cookie: %+v", cookies)
	}
	if _, err := w.complete(t, target, cookie); err != nil {
		t.Fatalf("the genuine callback failed after the forged one: %v", err)
	}
}

func TestCompleteRejectsAnExpiredFlowCookie(t *testing.T) {
	clock := newManualClock()
	w := newAppWorld(t, isis.WithClock(clock.Now))
	location, cookie := w.startSignIn(t, isis.SignIn{})
	target := w.fake.Authorize(location, ada)
	clock.Advance(11 * time.Minute)
	if _, err := w.complete(t, target, cookie); !errors.Is(err, isis.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch for an expired flow cookie, got %v", err)
	}
}

func TestSignInChallengeIsTheS256OfTheVerifierSentToTheTokenEndpoint(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	if _, err := w.complete(t, w.fake.Authorize(location, ada), cookie); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	var verifier string
	for _, request := range w.fake.Requests() {
		if request.Form.Get("grant_type") == "authorization_code" {
			verifier = request.Form.Get("code_verifier")
		}
	}
	digest := sha256.Sum256([]byte(verifier))
	if verifier == "" || parsed.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(digest[:]) {
		t.Fatalf("code_challenge %q is not S256(%q)", parsed.Query().Get("code_challenge"), verifier)
	}
}

func TestCompleteRejectsBrokenCallbacks(t *testing.T) {
	w := newAppWorld(t)
	tamper := func(target string, mutate func(url.Values)) string {
		parsed, _ := url.Parse(target)
		query := parsed.Query()
		mutate(query)
		parsed.RawQuery = query.Encode()
		return parsed.String()
	}
	cases := map[string]struct {
		login  isistest.Login
		change func(url.Values)
		want   error
	}{
		"state mismatch":  {ada, func(query url.Values) { query.Set("state", "forged") }, isis.ErrStateMismatch},
		"issuer mismatch": {ada, func(query url.Values) { query.Set("iss", "https://evil.example") }, isis.ErrIssuerMismatch},
		"issuer missing":  {ada, func(query url.Values) { query.Del("iss") }, isis.ErrIssuerMismatch},
		"nonce mismatch":  {isistest.Login{Subject: "user-1", Nonce: "replayed"}, func(url.Values) {}, isis.ErrNonceMismatch},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			location, cookie := w.startSignIn(t, isis.SignIn{})
			_, err := w.complete(t, tamper(w.fake.Authorize(location, test.login), test.change), cookie)
			if !errors.Is(err, test.want) {
				t.Fatalf("expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestCompleteRejectsMissingOrForeignFlowCookie(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	target := w.fake.Authorize(location, ada)
	if _, err := w.complete(t, target, nil); !errors.Is(err, isis.ErrStateMismatch) {
		t.Fatalf("missing cookie: %v", err)
	}
	forged := *cookie
	forged.Value = cookie.Value[:len(cookie.Value)-3] + "AAA"
	if _, err := w.complete(t, target, &forged); !errors.Is(err, isis.ErrStateMismatch) {
		t.Fatalf("forged cookie: %v", err)
	}
}

func TestCompleteSurfacesAuthorizationErrors(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	parsed, _ := url.Parse(location)
	target := redirectURL + "?error=access_denied&error_description=no&state=" + url.QueryEscape(parsed.Query().Get("state")) + "&iss=" + url.QueryEscape(w.fake.URL())
	_, err := w.complete(t, target, cookie)
	var oauthFailure *isis.OAuthError
	if !errors.As(err, &oauthFailure) || oauthFailure.Code != "access_denied" {
		t.Fatalf("expected access_denied, got %v", err)
	}
}

func TestCompleteAcceptsMissingIssuerWhenNotAdvertised(t *testing.T) {
	w := newAppWorld(t)
	w.fake.OmitIssuerParameter()
	issuer, err := isis.Discover(t.Context(), w.fake.URL(), isis.WithHTTPClient(w.fake.HTTPClient()), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	app, err := issuer.App(isis.AppConfig{ClientID: "web", Auth: isis.ClientSecret("s3cret"), RedirectURL: redirectURL, StateKey: [32]byte{9}})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	if err := app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "/login", nil), isis.SignIn{}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Complete(httptest.NewRecorder(), callback(w.fake.Authorize(recorder.Result().Header.Get("Location"), ada), recorder.Result().Cookies()[0])); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshReturnsRotatedRefreshToken(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	original := signedIn.Tokens.RefreshToken
	refreshed, err := w.app.Refresh(t.Context(), original, signedIn.Caller.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.RefreshToken == "" || refreshed.RefreshToken == original || refreshed.AccessToken == signedIn.Tokens.AccessToken {
		t.Fatalf("tokens were not rotated: %+v", refreshed)
	}
	_, err = w.app.Refresh(t.Context(), original, signedIn.Caller.Subject)
	var oauthFailure *isis.OAuthError
	if !errors.As(err, &oauthFailure) || oauthFailure.Code != "invalid_grant" || oauthFailure.Status != http.StatusBadRequest {
		t.Fatalf("replayed refresh token accepted: %v", err)
	}
}

func TestSignOutURLCarriesHintAndRedirect(t *testing.T) {
	w := newAppWorld(t)
	target, err := w.app.SignOutURL("id-token", "https://app.example.com/bye", "xyz")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(target)
	query := parsed.Query()
	if parsed.Path != "/oauth2/logout" || query.Get("id_token_hint") != "id-token" || query.Get("post_logout_redirect_uri") != "https://app.example.com/bye" || query.Get("state") != "xyz" || query.Get("client_id") != "web" {
		t.Fatalf("unexpected sign-out url %s", target)
	}
}

func TestAppRequiresCompleteConfiguration(t *testing.T) {
	w := newWorld(t)
	for name, config := range map[string]isis.AppConfig{
		"no client":      {Auth: isis.ClientSecret("s"), RedirectURL: redirectURL, StateKey: [32]byte{1}},
		"no auth":        {ClientID: "web", RedirectURL: redirectURL, StateKey: [32]byte{1}},
		"empty secret":   {ClientID: "web", Auth: isis.ClientSecret(""), RedirectURL: redirectURL, StateKey: [32]byte{1}},
		"zero state key": {ClientID: "web", Auth: isis.ClientSecret("s"), RedirectURL: redirectURL},
		"bad key":        {ClientID: "web", Auth: isis.PrivateKey(nil, "k"), RedirectURL: redirectURL, StateKey: [32]byte{1}},
	} {
		if _, err := w.issuer.App(config); err == nil {
			t.Errorf("%s: configuration accepted", name)
		}
	}
}

type idTokenSwap struct {
	idToken func() string
}

func (swap *idTokenSwap) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil || swap.idToken == nil || request.URL.Path != "/oauth2/token" {
		return response, err
	}
	defer response.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	body["id_token"] = swap.idToken()
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	response.Body, response.ContentLength = io.NopCloser(bytes.NewReader(encoded)), int64(len(encoded))
	response.Header.Del("Content-Length")
	return response, nil
}

func TestCompleteEnforcesTheRequestedMaxAgeAndACR(t *testing.T) {
	swap := &idTokenSwap{}
	w := newAppWorld(t, isis.WithHTTPClient(&http.Client{Transport: swap}))
	now := time.Now()
	cases := map[string]struct {
		signIn isis.SignIn
		claims map[string]any
		want   error
	}{
		"recent authentication":     {isis.SignIn{MaxAge: 5 * time.Minute}, map[string]any{"auth_time": now.Add(-100 * time.Second).Unix()}, nil},
		"stale authentication":      {isis.SignIn{MaxAge: 5 * time.Minute}, map[string]any{"auth_time": now.Add(-400 * time.Second).Unix()}, isis.ErrStaleAuthentication},
		"auth_time missing":         {isis.SignIn{MaxAge: 5 * time.Minute}, nil, isis.ErrMalformed},
		"acr in the list":           {isis.SignIn{ACRValues: []string{"phr", "mfa"}}, map[string]any{"acr": "mfa"}, nil},
		"acr outside the list":      {isis.SignIn{ACRValues: []string{"phr", "mfa"}}, map[string]any{"acr": "pwd"}, isis.ErrUnmetACR},
		"acr missing":               {isis.SignIn{ACRValues: []string{"phr"}}, nil, isis.ErrUnmetACR},
		"neither max_age nor acr":   {isis.SignIn{}, nil, nil},
		"unrequested old auth_time": {isis.SignIn{}, map[string]any{"auth_time": now.Add(-time.Hour).Unix()}, nil},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			location, cookie := w.startSignIn(t, test.signIn)
			parsed, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			claims := map[string]any{"sub": "user-1", "sid": "sid-1", "nonce": parsed.Query().Get("nonce")}
			for claim, value := range test.claims {
				claims[claim] = value
			}
			target := w.fake.Authorize(location, ada)
			swap.idToken = func() string { return w.fake.StandardIDToken("web", claims) }
			_, err = w.complete(t, target, cookie)
			if test.want == nil && err != nil {
				t.Fatal(err)
			}
			if test.want != nil && (!errors.Is(err, test.want) || !errors.Is(err, isis.ErrInvalidToken)) {
				t.Fatalf("expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestSignInBoundsTheReturnPath(t *testing.T) {
	w := newAppWorld(t)
	longest := "/" + strings.Repeat("&", 2047)
	recorder := httptest.NewRecorder()
	signIn := isis.SignIn{ReturnTo: longest, MaxAge: time.Hour, ACRValues: []string{"urn:mace:incommon:iap:silver", "urn:mace:incommon:iap:bronze", "phishing-resistant"}}
	if err := w.app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "/login", nil), signIn); err != nil {
		t.Fatal(err)
	}
	if size := len(recorder.Header().Get("Set-Cookie")); size > 4096 {
		t.Fatalf("the flow cookie is %d bytes, over 4096", size)
	}
	signIn.ReturnTo += "a"
	err := w.app.SignIn(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/login", nil), signIn)
	if !errors.Is(err, isis.ErrInvalidReturnTo) {
		t.Fatalf("a 2049 byte return path: %v", err)
	}
}

func TestPublicClientSignsInWithPKCEOnlyAndRefreshes(t *testing.T) {
	w := newWorld(t)
	w.fake.RegisterClient(isistest.Client{ID: "spa", Public: true, RedirectURI: redirectURL})
	app, err := w.issuer.App(isis.AppConfig{ClientID: "spa", Auth: isis.PublicClient(), RedirectURL: redirectURL, Scopes: []string{"offline_access"}, StateKey: [32]byte{4}})
	if err != nil {
		t.Fatal(err)
	}
	public := appWorld{world: w, app: app}
	location, cookie := public.startSignIn(t, isis.SignIn{})
	signedIn, err := public.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Refresh(t.Context(), signedIn.Tokens.RefreshToken, signedIn.Caller.Subject); err != nil {
		t.Fatal(err)
	}
	requests := w.fake.Requests()
	if len(requests) != 2 || requests[0].Form.Get("code_verifier") == "" {
		t.Fatalf("unexpected token requests %+v", requests)
	}
	for _, request := range requests {
		if request.Header.Get("Authorization") != "" || request.Form.Has("client_assertion") || request.Form.Get("client_id") != "spa" {
			t.Fatalf("a public client sent credentials: %v %v", request.Header, request.Form)
		}
	}
}

func TestStandardSignInDoesNotTakeScpFromTheIDToken(t *testing.T) {
	profile, err := isis.Standard(isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}})
	if err != nil {
		t.Fatal(err)
	}
	swap := &idTokenSwap{}
	w := newAppWorld(t, isis.WithProfile(profile), isis.WithHTTPClient(&http.Client{Transport: swap}))
	location, cookie := w.startSignIn(t, isis.SignIn{})
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"sub": "user-1", "nonce": parsed.Query().Get("nonce"), "scp": []string{"admin"}}
	target := w.fake.Authorize(location, ada)
	swap.idToken = func() string { return w.fake.StandardIDToken("web", claims) }
	signedIn, err := w.complete(t, target, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if len(signedIn.Caller.Scopes) != 0 {
		t.Fatalf("Caller.Scopes holds %v from the id token", signedIn.Caller.Scopes)
	}
}

func TestSignInNeverSendsAZeroMaxAgeForASubSecondDuration(t *testing.T) {
	w := newAppWorld(t)
	for name, scenario := range map[string]struct {
		maxAge time.Duration
		want   string
	}{
		"sub-second rounds up": {500 * time.Millisecond, "1"},
		"one nanosecond":       {time.Nanosecond, "1"},
		"one second":           {time.Second, "1"},
		"longer truncates":     {1500 * time.Millisecond, "1"},
	} {
		location, _ := w.startSignIn(t, isis.SignIn{MaxAge: scenario.maxAge})
		if got := mustQuery(t, location).Get("max_age"); got != scenario.want {
			t.Errorf("%s: max_age %q, want %q", name, got, scenario.want)
		}
	}
}

func TestSignInBoundsTheACRValuesKeptInTheFlowCookie(t *testing.T) {
	w := newAppWorld(t)
	longest := []string{strings.Repeat("a", 127), strings.Repeat("b", 128)}
	_, cookie := w.startSignIn(t, isis.SignIn{ReturnTo: "/" + strings.Repeat("r", 2047), MaxAge: time.Hour, ACRValues: longest})
	if size := len(cookie.String()); size > 4096 {
		t.Fatalf("flow cookie is %d bytes", size)
	}
	recorder := httptest.NewRecorder()
	err := w.app.SignIn(recorder, httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil), isis.SignIn{ACRValues: []string{strings.Repeat("a", 128), strings.Repeat("b", 128)}})
	if !errors.Is(err, isis.ErrInvalidACRValues) || len(recorder.Result().Cookies()) != 0 {
		t.Fatalf("oversized ACRValues accepted: error %v", err)
	}
}

func TestRefreshRequiresTheExpectedSubject(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Refresh(t.Context(), signedIn.Tokens.RefreshToken, ""); err == nil {
		t.Fatal("a refresh without the expected subject was accepted")
	}
}

func TestSignInReadsTheAuthenticationMethodReferencesOfTheIDToken(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	login := ada
	login.AMR = []string{isis.AMRPassword, isis.AMROneTimePassword, isis.AMRMultiFactor}
	signedIn, err := w.complete(t, w.fake.Authorize(location, login), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pwd", "otp", "mfa"}; !slices.Equal(signedIn.Caller.AMR, want) {
		t.Fatalf("Caller.AMR = %v, want %v", signedIn.Caller.AMR, want)
	}
}

func TestSignInWithoutAMRLeavesItNil(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.Caller.AMR != nil {
		t.Fatalf("Caller.AMR = %v, want nil", signedIn.Caller.AMR)
	}
}
