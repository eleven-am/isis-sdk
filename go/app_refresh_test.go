package isis_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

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
