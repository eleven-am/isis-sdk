package isis

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

const (
	backChannelEvent     = "http://schemas.openid.net/event/backchannel-logout"
	backChannelBodyLimit = 64 << 10
	logoutTokenField     = "logout_token"
)

type LogoutNotice struct {
	Subject   string
	SessionID string
	TokenID   string
}

type logoutClaims struct {
	Subject   string                     `json:"sub"`
	SessionID string                     `json:"sid"`
	TokenID   string                     `json:"jti"`
	Events    map[string]json.RawMessage `json:"events"`
	Nonce     json.RawMessage            `json:"nonce"`
}

func (app *App) verifyLogoutToken(ctx context.Context, raw string) (LogoutNotice, error) {
	payload, err := app.issuer.typedVerifier(app.config.ClientID, app.issuer.profile.logoutTokenTypes()...).verify(ctx, raw)
	if err != nil {
		return LogoutNotice{}, err
	}
	var claims logoutClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return LogoutNotice{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, announced := claims.Events[backChannelEvent]; !announced {
		return LogoutNotice{}, fmt.Errorf("%w: logout event missing", ErrMalformed)
	}
	if claims.Nonce != nil {
		return LogoutNotice{}, fmt.Errorf("%w: a logout token must not carry a nonce", ErrMalformed)
	}
	if claims.Subject == "" && claims.SessionID == "" {
		return LogoutNotice{}, fmt.Errorf("%w: sub or sid is required", ErrMalformed)
	}
	if claims.TokenID == "" {
		return LogoutNotice{}, fmt.Errorf("%w: jti is required", ErrMalformed)
	}
	return LogoutNotice{Subject: claims.Subject, SessionID: claims.SessionID, TokenID: claims.TokenID}, nil
}

func (app *App) BackChannelLogout(handle func(context.Context, LogoutNotice) error) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		if request.Method != http.MethodPost {
			response.Header().Set("Allow", http.MethodPost)
			http.Error(response, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		request.Body = http.MaxBytesReader(response, request.Body, backChannelBodyLimit)
		if err := request.ParseForm(); err != nil {
			writeLogoutRefusal(response, http.StatusBadRequest)
			return
		}
		notice, err := app.verifyLogoutToken(request.Context(), request.PostForm.Get(logoutTokenField))
		if err != nil {
			writeLogoutRefusal(response, refusalStatus(err, http.StatusBadRequest))
			return
		}
		if err := handle(request.Context(), notice); err != nil {
			writeLogoutRefusal(response, http.StatusInternalServerError)
			return
		}
		response.WriteHeader(http.StatusOK)
	})
}

func writeLogoutRefusal(response http.ResponseWriter, status int) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(map[string]string{"error": "invalid_request"})
}
