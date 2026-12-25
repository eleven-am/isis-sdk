package isis_test

import (
	"net/url"
	"testing"
)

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
