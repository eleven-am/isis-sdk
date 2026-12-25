package isis_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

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
