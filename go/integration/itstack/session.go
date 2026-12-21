//go:build integration

package itstack

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"time"
)

type Session struct {
	config        Config
	base          *url.URL
	client        *http.Client
	authenticator *authenticator
	jar           *cookiejar.Jar
	jarFile       string
}

func NewSession(config Config) (*Session, error) {
	base, err := url.Parse(config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("parse the issuer: %w", err)
	}
	authenticator, err := loadAuthenticator(config.TOTPFile)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Session{config: config, base: base, authenticator: authenticator, jar: jar, client: &http.Client{Jar: jar, Timeout: 20 * time.Second}}, nil
}

func (session *Session) Call(method string, path string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, session.config.Issuer+path, reader)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Origin", session.config.Issuer)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := session.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	payload, _ := io.ReadAll(response.Body)
	if response.StatusCode >= 400 {
		return response.StatusCode, fmt.Errorf("%s %s answered %d: %s", method, path, response.StatusCode, truncate(string(payload)))
	}
	if out != nil && len(payload) > 0 {
		if err := json.Unmarshal(payload, out); err != nil {
			return response.StatusCode, fmt.Errorf("%s %s: unreadable response: %w", method, path, err)
		}
	}
	return response.StatusCode, nil
}

func (session *Session) Must(method string, path string, body any, out any, want int) error {
	status, err := session.Call(method, path, body, out)
	if status == want {
		return nil
	}
	if err == nil {
		err = fmt.Errorf("%s %s answered %d, wanted %d", method, path, status, want)
	}
	return err
}

func (session *Session) SignedIn() (bool, error) {
	status, err := session.Call(http.MethodGet, "/api/me", nil, nil)
	if status == http.StatusUnauthorized {
		return false, nil
	}
	return err == nil, err
}

func (session *Session) SignIn() error {
	password, err := session.config.adminPassword()
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		var started challenge
		if err := session.Must(http.MethodPost, "/api/login/password", map[string]string{"email": AdminEmail, "password": password}, &started, http.StatusOK); err != nil {
			return err
		}
		if status, _ := session.submitCode("/api/login/code", started); status == http.StatusOK {
			return nil
		}
		time.Sleep(untilNextWindow())
	}
	return errors.New("sign-in refused twice")
}

func (session *Session) Confirm() error {
	var started challenge
	if err := session.Must(http.MethodPost, "/api/confirmations", map[string]string{"return_url": "/admin"}, &started, http.StatusOK); err != nil {
		return err
	}
	if status, err := session.submitCode("/api/login/code", started); status != http.StatusOK {
		return fmt.Errorf("second step answered %d: %w", status, err)
	}
	return nil
}

type challenge struct {
	TransactionID string `json:"transaction_id"`
	Method        string `json:"method"`
}

func (session *Session) submitCode(path string, started challenge) (int, error) {
	return session.Call(http.MethodPost, path, map[string]string{"transaction_id": started.TransactionID, "method": started.Method, "code": session.authenticator.nextCode()}, nil)
}

func truncate(text string) string {
	if len(text) > 300 {
		return text[:300]
	}
	return text
}

func writeFile(path string, content []byte) error {
	return os.WriteFile(path, content, 0o600)
}
