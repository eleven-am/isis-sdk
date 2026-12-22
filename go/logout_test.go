package isis_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
	isistest "github.com/eleven-am/isis-sdk/go/isistest"
)

func logoutRequest(token string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "https://app.example.com/backchannel", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

func TestBackChannelLogoutDeliversVerifiedNotice(t *testing.T) {
	w := newAppWorld(t)
	var notice isis.LogoutNotice
	handler := w.app.BackChannelLogout(func(_ context.Context, received isis.LogoutNotice) error {
		notice = received
		return nil
	})
	recorder := serve(handler, logoutRequest(w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", Subject: "user-1", SessionID: "sid-1"})))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d", recorder.Code)
	}
	if notice.Subject != "user-1" || notice.SessionID != "sid-1" || notice.TokenID == "" {
		t.Fatalf("notice wrong: %+v", notice)
	}
}

func TestBackChannelLogoutAcceptsSessionOnlyTokens(t *testing.T) {
	w := newAppWorld(t)
	delivered := false
	handler := w.app.BackChannelLogout(func(context.Context, isis.LogoutNotice) error {
		delivered = true
		return nil
	})
	recorder := serve(handler, logoutRequest(w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", SessionID: "sid-1"})))
	if recorder.Code != http.StatusOK || !delivered {
		t.Fatalf("status %d", recorder.Code)
	}
}

func TestBackChannelLogoutAcceptsSubjectOnlyTokens(t *testing.T) {
	w := newAppWorld(t)
	var notice isis.LogoutNotice
	handler := w.app.BackChannelLogout(func(_ context.Context, delivered isis.LogoutNotice) error {
		notice = delivered
		return nil
	})
	recorder := serve(handler, logoutRequest(w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", Subject: "user-1"})))
	if recorder.Code != http.StatusOK || notice.Subject != "user-1" || notice.SessionID != "" {
		t.Fatalf("status %d, notice %+v", recorder.Code, notice)
	}
}

func TestBackChannelLogoutRefusesInvalidTokens(t *testing.T) {
	w := newAppWorld(t)
	cases := map[string]string{
		"nonce present":  w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", Subject: "user-1", WithNonce: true}),
		"no event":       w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", Subject: "user-1", NoEvent: true}),
		"no sub or sid":  w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web"}),
		"wrong audience": w.fake.LogoutToken(isistest.LogoutToken{ClientID: "other", Subject: "user-1"}),
		"not a logout":   w.fake.AssertionFor("web", userCaller()),
		"missing token":  "",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			delivered := false
			handler := w.app.BackChannelLogout(func(context.Context, isis.LogoutNotice) error {
				delivered = true
				return nil
			})
			recorder := serve(handler, logoutRequest(token))
			if recorder.Code != http.StatusBadRequest || delivered {
				t.Fatalf("status %d, delivered %v", recorder.Code, delivered)
			}
		})
	}
}

func TestBackChannelLogoutReportsHandlerFailureAndWrongMethod(t *testing.T) {
	w := newAppWorld(t)
	failing := w.app.BackChannelLogout(func(context.Context, isis.LogoutNotice) error { return errors.New("store down") })
	if recorder := serve(failing, logoutRequest(w.fake.LogoutToken(isistest.LogoutToken{ClientID: "web", Subject: "user-1"}))); recorder.Code != http.StatusInternalServerError {
		t.Fatalf("handler failure: status %d", recorder.Code)
	}
	if recorder := serve(failing, httptest.NewRequest(http.MethodGet, "/backchannel", nil)); recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: status %d", recorder.Code)
	}
}
