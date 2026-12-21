//go:build integration

package itstack

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const maxRedirects = 10

func OpenBrowser(config Config, jarFile string) (*Session, error) {
	session, err := NewSession(config)
	if err != nil {
		return nil, err
	}
	session.jarFile = jarFile
	if err := session.loadJar(); err != nil {
		return nil, err
	}
	return session, nil
}

func (session *Session) EnsureSignedIn() error {
	signedIn, err := session.SignedIn()
	if err != nil || signedIn {
		return err
	}
	return session.SignIn()
}

func (session *Session) Browse(location string, stopAt string) (string, error) {
	client := *session.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for range maxRedirects {
		if strings.HasPrefix(location, stopAt) {
			return location, nil
		}
		reply, err := client.Get(location)
		if err != nil {
			return "", err
		}
		reply.Body.Close()
		next := reply.Header.Get("Location")
		if next == "" && strings.Contains(location, "/consent?request=") {
			if next, err = session.allowConsent(location); err != nil {
				return "", err
			}
		}
		if next == "" {
			return "", fmt.Errorf("%s answered %d without a redirect", location, reply.StatusCode)
		}
		if location, err = resolve(location, next); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("no redirect to %s", stopAt)
}

func resolve(from string, next string) (string, error) {
	base, err := url.Parse(from)
	if err != nil {
		return "", err
	}
	target, err := base.Parse(next)
	if err != nil {
		return "", err
	}
	return target.String(), nil
}

func (session *Session) allowConsent(location string) (string, error) {
	parsed, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	request := parsed.Query().Get("request")
	var pending struct {
		Scopes []struct {
			Scope    string `json:"scope"`
			Required bool   `json:"required"`
		} `json:"scopes"`
	}
	if err := session.Must(http.MethodGet, "/api/consent?request="+url.QueryEscape(request), nil, &pending, http.StatusOK); err != nil {
		return "", err
	}
	optional := []string{}
	for _, scope := range pending.Scopes {
		if !scope.Required {
			optional = append(optional, scope.Scope)
		}
	}
	var decided struct {
		RedirectTo string `json:"redirect_to"`
	}
	body := map[string]any{"request_id": request, "decision": "allow", "scopes": optional}
	if err := session.Must(http.MethodPost, "/api/consent", body, &decided, http.StatusOK); err != nil {
		return "", err
	}
	return decided.RedirectTo, nil
}

func (session *Session) loadJar() error {
	raw, err := os.ReadFile(session.jarFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var cookies []*http.Cookie
	if err := json.Unmarshal(raw, &cookies); err != nil {
		return fmt.Errorf("read the cookie jar: %w", err)
	}
	session.jar.SetCookies(session.base, cookies)
	return nil
}

func (session *Session) SaveJar() error {
	encoded, err := json.Marshal(session.jar.Cookies(session.base))
	if err != nil {
		return err
	}
	return writeFile(session.jarFile, encoded)
}
