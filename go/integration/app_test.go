//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

func TestApplicationSignInRefreshAndLogoutWithBackChannelDelivery(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	app, err := issuer.App(isis.AppConfig{
		ClientID: world.Applications.Web.ClientID, Auth: isis.ClientSecret(world.Applications.Web.ClientSecret), RedirectURL: itstack.WebRedirect,
		Scopes: []string{"profile", "email", "groups", "offline_access"}, StateKey: [32]byte{7},
	})
	if err != nil {
		t.Fatal(err)
	}
	notices := make(chan isis.LogoutNotice, 4)
	mux := http.NewServeMux()
	mux.Handle("/backchannel", app.BackChannelLogout(func(_ context.Context, notice isis.LogoutNotice) error {
		notices <- notice
		return nil
	}))
	listen(t, itstack.AppsAddress, mux)

	browser := world.signedInBrowser(t)

	started := httptest.NewRecorder()
	if err := app.SignIn(started, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18091/login", nil), isis.SignIn{ReturnTo: "/dashboard"}); err != nil {
		t.Fatal(err)
	}
	callbackURL, err := browser.Browse(started.Result().Header.Get("Location"), itstack.WebRedirect)
	if err != nil {
		t.Fatal(err)
	}
	callback := httptest.NewRequest(http.MethodGet, callbackURL, nil)
	for _, cookie := range started.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	signedIn, err := app.Complete(httptest.NewRecorder(), callback)
	if err != nil {
		t.Fatal(err)
	}
	caller := signedIn.Caller
	if signedIn.ReturnTo != "/dashboard" || signedIn.SessionID == "" || caller.Person == nil || caller.Person.Email != itstack.AdminEmail || caller.Credential != isis.CredentialSession {
		t.Fatalf("unexpected sign-in %+v", signedIn)
	}
	if signedIn.Tokens.RefreshToken == "" {
		t.Fatal("no refresh token was issued for offline_access")
	}
	info, err := app.UserInfo(t.Context(), signedIn.Tokens.AccessToken, caller.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if info.Person == nil || info.Person.Email != itstack.AdminEmail {
		t.Fatalf("unexpected user info %+v", info)
	}

	refreshed, err := app.Refresh(t.Context(), signedIn.Tokens.RefreshToken, signedIn.Caller.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.RefreshToken == "" || refreshed.AccessToken == signedIn.Tokens.AccessToken {
		t.Fatalf("refresh did not rotate: %+v", refreshed)
	}
	if _, err := app.Refresh(t.Context(), signedIn.Tokens.RefreshToken, signedIn.Caller.Subject); err == nil {
		t.Fatal("a rotated refresh token was accepted again")
	}

	signOut, err := app.SignOutURL(signedIn.IDToken, itstack.WebPostLogout, "bye")
	if err != nil {
		t.Fatal(err)
	}
	landed, err := browser.Browse(signOut, itstack.WebPostLogout)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(landed, "state=bye") {
		t.Fatalf("logout landed on %s", landed)
	}
	if status, _ := browser.Call(http.MethodGet, "/api/me", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("the session survived logout: /api/me answered %d", status)
	}
	select {
	case notice := <-notices:
		if notice.SessionID != signedIn.SessionID || notice.Subject != caller.Subject {
			t.Fatalf("back-channel notice %+v does not match the session %s", notice, signedIn.SessionID)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("no back-channel logout notice arrived")
	}
}

func TestPublicApplicationSignsInWithPKCEOnlyAndRefreshes(t *testing.T) {
	world := requireStack(t)
	app, err := world.issuerFor(t).App(isis.AppConfig{
		ClientID: world.Applications.Public.ClientID, Auth: isis.PublicClient(), RedirectURL: itstack.WebRedirect,
		Scopes: []string{"email", "offline_access"}, StateKey: [32]byte{8},
	})
	if err != nil {
		t.Fatal(err)
	}
	browser := world.signedInBrowser(t)
	started := httptest.NewRecorder()
	if err := app.SignIn(started, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18091/login", nil), isis.SignIn{}); err != nil {
		t.Fatal(err)
	}
	callbackURL, err := browser.Browse(started.Result().Header.Get("Location"), itstack.WebRedirect)
	if err != nil {
		t.Fatal(err)
	}
	callback := httptest.NewRequest(http.MethodGet, callbackURL, nil)
	for _, cookie := range started.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	signedIn, err := app.Complete(httptest.NewRecorder(), callback)
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.Caller.Person == nil || signedIn.Caller.Person.Email != itstack.AdminEmail {
		t.Fatalf("unexpected sign-in %+v", signedIn)
	}
	refreshed, err := app.Refresh(t.Context(), signedIn.Tokens.RefreshToken, signedIn.Caller.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.AccessToken == signedIn.Tokens.AccessToken {
		t.Fatalf("refresh did not rotate: %+v", refreshed)
	}
}
