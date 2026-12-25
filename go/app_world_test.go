package isis_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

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

func (w appWorld) complete(t *testing.T, target string, cookie *http.Cookie) (isis.SignedIn, error) {
	t.Helper()
	return w.app.Complete(httptest.NewRecorder(), callback(target, cookie))
}

func callback(target string, cookie *http.Cookie) *http.Request {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	return request
}

var ada = isistest.Login{Subject: "user-1", SessionID: "sid-1", Email: "ada@example.com", EmailVerified: true, Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace", Groups: []string{"staff"}}
