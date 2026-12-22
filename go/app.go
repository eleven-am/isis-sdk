package isis

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type AppConfig struct {
	ClientID    string
	Auth        ClientAuth
	RedirectURL string
	Scopes      []string
	StateKey    [32]byte
}

type SignIn struct {
	ReturnTo  string
	Prompt    string
	MaxAge    time.Duration
	ACRValues []string
}

const (
	maxReturnToBytes  = 2048
	maxACRValuesBytes = 256
)

type SignedIn struct {
	Caller    Caller
	Tokens    *oauth2.Token
	IDToken   string
	Scopes    []string
	SessionID string
	ReturnTo  string
}

type App struct {
	issuer   *Issuer
	config   AppConfig
	scopes   []string
	endpoint *endpoint
	sealer   flowSealer
	idTokens *oidc.IDTokenVerifier
}

type sessionClaim struct {
	SessionID string `json:"sid"`
}

func (issuer *Issuer) App(config AppConfig) (*App, error) {
	if config.ClientID == "" || config.RedirectURL == "" {
		return nil, errors.New("isis: ClientID and RedirectURL are required")
	}
	if config.Auth == nil {
		return nil, errors.New("isis: client authentication is required")
	}
	if err := config.Auth.validate(); err != nil {
		return nil, err
	}
	if !issuer.openIDConnect {
		return nil, errors.New("isis: sign-in needs an OpenID Connect discovery document")
	}
	if issuer.metadata.AuthorizationEndpoint == "" {
		return nil, errors.New("isis: discovery document has no authorization_endpoint")
	}
	tokenEndpoint, err := issuer.tokenEndpoint(config.ClientID, config.Auth, nil)
	if err != nil {
		return nil, err
	}
	sealer, err := newFlowSealer(config.StateKey)
	if err != nil {
		return nil, err
	}
	return &App{
		issuer:   issuer,
		config:   config,
		scopes:   withOpenID(config.Scopes),
		endpoint: tokenEndpoint,
		sealer:   sealer,
		idTokens: issuer.idTokenVerifier(config.ClientID),
	}, nil
}

func withOpenID(scopes []string) []string {
	if slices.Contains(scopes, oidc.ScopeOpenID) {
		return slices.Clone(scopes)
	}
	return append([]string{oidc.ScopeOpenID}, scopes...)
}

func (issuer *Issuer) idTokenVerifier(clientID string) *oidc.IDTokenVerifier {
	return oidc.NewVerifier(issuer.url, issuer.keys, &oidc.Config{
		ClientID:             clientID,
		SupportedSigningAlgs: issuer.algorithmNames(),
		SkipIssuerCheck:      true,
		Now:                  func() time.Time { return issuer.now().Add(-issuer.leeway) },
	})
}

func (app *App) SignIn(response http.ResponseWriter, request *http.Request, signIn SignIn) error {
	if len(signIn.ReturnTo) > maxReturnToBytes || !isLocalPath(signIn.ReturnTo) {
		return ErrInvalidReturnTo
	}
	if len(strings.Join(signIn.ACRValues, " ")) > maxACRValuesBytes {
		return ErrInvalidACRValues
	}
	current, err := newFlow(signIn, app.issuer.now())
	if err != nil {
		return err
	}
	sealed, err := app.sealer.seal(current)
	if err != nil {
		return err
	}
	http.SetCookie(response, flowCookie(sealed, flowCookieLifetime))
	http.Redirect(response, request, app.authorizationURL(current, signIn), http.StatusFound)
	return nil
}

func isLocalPath(path string) bool {
	if path == "" {
		return true
	}
	if strings.ContainsFunc(path, isControlOrBackslash) {
		return false
	}
	location, err := url.Parse(path)
	return err == nil && location.Scheme == "" && location.Host == "" && strings.HasPrefix(location.Path, "/") && !strings.HasPrefix(location.Path, "//")
}

func isControlOrBackslash(character rune) bool {
	return character < 0x20 || character == 0x7f || character == '\\'
}

func newFlow(signIn SignIn, now time.Time) (flow, error) {
	state, err := randomToken()
	if err != nil {
		return flow{}, err
	}
	nonce, err := randomToken()
	if err != nil {
		return flow{}, err
	}
	verifier := oauth2.GenerateVerifier()
	current := flow{State: state, Nonce: nonce, Verifier: verifier, ReturnTo: signIn.ReturnTo, ACRValues: signIn.ACRValues, Expires: now.Add(flowCookieLifetime).Unix()}
	if signIn.MaxAge > 0 {
		seconds := max(int64(signIn.MaxAge/time.Second), 1)
		current.MaxAge = &seconds
	}
	return current, nil
}

func (app *App) authorizationURL(current flow, signIn SignIn) string {
	challenge := sha256.Sum256([]byte(current.Verifier))
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {app.config.ClientID},
		"redirect_uri":          {app.config.RedirectURL},
		"scope":                 {strings.Join(app.scopes, " ")},
		"state":                 {current.State},
		"nonce":                 {current.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	if signIn.Prompt != "" {
		query.Set("prompt", signIn.Prompt)
	}
	if current.MaxAge != nil {
		query.Set("max_age", strconv.FormatInt(*current.MaxAge, 10))
	}
	if len(current.ACRValues) > 0 {
		query.Set("acr_values", strings.Join(current.ACRValues, " "))
	}
	return app.issuer.metadata.AuthorizationEndpoint + "?" + query.Encode()
}

func (app *App) Complete(response http.ResponseWriter, request *http.Request) (SignedIn, error) {
	current, err := app.openFlow(request)
	if err != nil {
		return SignedIn{}, err
	}
	query := request.URL.Query()
	if err := matchState(query, current); err != nil {
		return SignedIn{}, err
	}
	clearFlowCookie(response)
	code, err := app.authorizationCode(query)
	if err != nil {
		return SignedIn{}, err
	}
	tokens, err := app.endpoint.token(request.Context(), url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {app.config.RedirectURL},
		"code_verifier": {current.Verifier},
	})
	if err != nil {
		return SignedIn{}, err
	}
	return app.signedIn(request, tokens, current)
}

func (app *App) openFlow(request *http.Request) (flow, error) {
	cookie, err := request.Cookie(flowCookieName)
	if err != nil {
		return flow{}, ErrStateMismatch
	}
	return app.sealer.open(cookie.Value, app.issuer.now())
}

func matchState(query url.Values, current flow) error {
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(current.State)) != 1 {
		return ErrStateMismatch
	}
	return nil
}

func (app *App) authorizationCode(query url.Values) (string, error) {
	if err := app.checkIssuerParameter(query); err != nil {
		return "", err
	}
	if code := query.Get("error"); code != "" {
		return "", &OAuthError{Code: code, Description: query.Get("error_description")}
	}
	if query.Get("code") == "" {
		return "", &OAuthError{Code: "invalid_response", Description: "the authorization response has no code"}
	}
	return query.Get("code"), nil
}

func (app *App) checkIssuerParameter(query url.Values) error {
	reported, present := query["iss"]
	if !present {
		if app.issuer.metadata.IssuerParameter {
			return ErrIssuerMismatch
		}
		return nil
	}
	if reported[0] != app.issuer.url {
		return ErrIssuerMismatch
	}
	return nil
}

func (app *App) signedIn(request *http.Request, tokens *oauth2.Token, current flow) (SignedIn, error) {
	raw := idTokenOf(tokens)
	if raw == "" {
		return SignedIn{}, &OAuthError{Code: "invalid_response", Description: "the token response has no id_token"}
	}
	verified, err := app.idTokens.Verify(request.Context(), raw)
	if err != nil {
		return SignedIn{}, errors.Join(ErrInvalidToken, err)
	}
	if verified.Issuer != app.issuer.url {
		return SignedIn{}, errTokenIssuer
	}
	if subtle.ConstantTimeCompare([]byte(verified.Nonce), []byte(current.Nonce)) != 1 {
		return SignedIn{}, ErrNonceMismatch
	}
	if verified.AccessTokenHash != "" {
		if err := verified.VerifyAccessToken(tokens.AccessToken); err != nil {
			return SignedIn{}, errors.Join(ErrInvalidToken, err)
		}
	}
	var payload json.RawMessage
	if err := verified.Claims(&payload); err != nil {
		return SignedIn{}, errors.Join(ErrMalformed, err)
	}
	claims, err := app.issuer.profile.decodeClaims(payload)
	if err != nil {
		return SignedIn{}, err
	}
	var session sessionClaim
	if err := json.Unmarshal(payload, &session); err != nil {
		return SignedIn{}, errors.Join(ErrMalformed, err)
	}
	if app.issuer.profile.requiresSessionID() && session.SessionID == "" {
		return SignedIn{}, fmt.Errorf("%w: sid is required", ErrMalformed)
	}
	claims.Credential, claims.SubjectType, claims.ClientID, claims.Scope, claims.ScopeList, claims.Expiry = string(CredentialSession), string(SubjectUser), app.config.ClientID, nil, nil, 0
	caller, err := claims.caller(app.issuer.profile, CredentialSession)
	if err != nil {
		return SignedIn{}, err
	}
	if err := app.checkAuthentication(claims, current); err != nil {
		return SignedIn{}, err
	}
	return SignedIn{Caller: caller, Tokens: tokens, IDToken: raw, Scopes: scopesOf(tokens), SessionID: session.SessionID, ReturnTo: current.ReturnTo}, nil
}

func (app *App) checkAuthentication(claims callerClaims, current flow) error {
	if current.MaxAge != nil {
		if claims.AuthTime == 0 {
			return fmt.Errorf("%w: auth_time is required when max_age is sent", ErrMalformed)
		}
		deadline := claims.AuthTime.Time().Add(time.Duration(*current.MaxAge) * time.Second)
		if app.issuer.now().Add(-app.issuer.leeway).After(deadline) {
			return ErrStaleAuthentication
		}
	}
	if len(current.ACRValues) > 0 && !slices.Contains(current.ACRValues, claims.ACR) {
		return ErrUnmetACR
	}
	return nil
}

func (app *App) Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if refreshToken == "" {
		return nil, errNoRefreshToken
	}
	refreshed, err := app.endpoint.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	if err != nil {
		return nil, err
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = refreshToken
	}
	return refreshed, nil
}

func (app *App) SignOutURL(idToken string, postLogoutRedirect string, state string) (string, error) {
	if app.issuer.metadata.EndSessionEndpoint == "" {
		return "", ErrNoEndSession
	}
	query := url.Values{"client_id": {app.config.ClientID}}
	for name, value := range map[string]string{"id_token_hint": idToken, "post_logout_redirect_uri": postLogoutRedirect, "state": state} {
		if value != "" {
			query.Set(name, value)
		}
	}
	return app.issuer.metadata.EndSessionEndpoint + "?" + query.Encode(), nil
}
