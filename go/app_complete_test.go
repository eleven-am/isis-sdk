package isis_test

import (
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
