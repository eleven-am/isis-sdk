//go:build integration

package integration

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

func TestTokenExchangeDelegatesAUsersTokenToAnotherAPI(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	userScope, targetScope := world.Scope("other.read"), world.Scope("target.read")

	app, err := issuer.App(isis.AppConfig{
		ClientID: world.Applications.Web.ClientID, Auth: isis.ClientSecret(world.Applications.Web.ClientSecret), RedirectURL: itstack.WebRedirect,
		Scopes: []string{"profile", userScope}, StateKey: [32]byte{8},
	})
	if err != nil {
		t.Fatal(err)
	}
	browser := world.signedInBrowser(t)

	started := httptest.NewRecorder()
	if err := app.SignIn(started, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18091/login", nil), isis.SignIn{}); err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(started.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query := authorization.Query()
	query.Set("resource", world.Resources.Other.URI)
	authorization.RawQuery = query.Encode()
	callbackURL, err := browser.Browse(authorization.String(), itstack.WebRedirect)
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

	actor := world.serviceWith(t, issuer, isis.ClientSecret(world.Resources.Other.ClientSecret), world.Resources.Other.ClientID, nil)
	exchanged, err := actor.Exchange(t.Context(), signedIn.Tokens.AccessToken, world.Resources.Target.URI, targetScope)
	if err != nil {
		t.Fatal(err)
	}
	target, err := issuer.Resource(isis.ResourceConfig{URI: world.Resources.Target.URI, Introspection: &isis.Introspection{ClientID: world.Resources.Target.ClientID, Auth: isis.ClientSecret(world.Resources.Target.ClientSecret)}})
	if err != nil {
		t.Fatal(err)
	}
	caller, err := target.Verify(bearerRequestFor(t, world.Resources.Target.URI, exchanged.AccessToken))
	if err != nil {
		t.Fatal(err)
	}
	if caller.Subject != signedIn.Caller.Subject || caller.Kind != isis.SubjectUser || !caller.HasScope(targetScope) || caller.Actor != world.Resources.Other.ClientID {
		t.Fatalf("unexpected delegated caller %+v", caller)
	}
}
