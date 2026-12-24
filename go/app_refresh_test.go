package isis_test

import (
	"errors"
	"net/http"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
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
