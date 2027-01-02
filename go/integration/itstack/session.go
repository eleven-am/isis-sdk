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
	return session.call(method, path, body, out, "")
}

func (session *Session) call(method string, path string, body any, out any, approvalID string) (int, error) {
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
	if approvalID != "" {
		request.Header.Set("X-Isis-Approval", approvalID)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := session.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	payload, _ := io.ReadAll(response.Body)
	if response.StatusCode == http.StatusConflict && approvalID == "" {
		var reply struct {
			Error    string          `json:"error"`
			Approval pendingApproval `json:"approval"`
		}
		if json.Unmarshal(payload, &reply) == nil && reply.Error == "approval_required" &&
			reply.Approval.ID != "" && reply.Approval.Snapshot != "" {
			return response.StatusCode, &reply.Approval
		}
	}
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
	var pending *pendingApproval
	if errors.As(err, &pending) {
		if err := session.approve(pending); err != nil {
			return err
		}
		status, err = session.call(method, path, body, out, pending.ID)
	}
	if status == want && err == nil {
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

type pendingApproval struct {
	ID       string `json:"id"`
	Snapshot string `json:"snapshot"`
}

func (*pendingApproval) Error() string { return "the fixture mutation requires approval" }

func (session *Session) approve(pending *pendingApproval) error {
	path := "/api/approvals/" + url.PathEscape(pending.ID) + "/decision/"
	const answer = "approved"
	var challenge struct {
		ID     string `json:"challenge_id"`
		Method string `json:"method"`
	}
	status, err := session.Call(http.MethodPost, path+"begin", map[string]string{
		"answer": answer, "snapshot": pending.Snapshot,
	}, &challenge)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("approval begin answered %d, wanted %d", status, http.StatusOK)
	}
	if challenge.Method != "totp" || challenge.ID == "" {
		return errors.New("the isolated SDK fixture requires a TOTP-only administrator")
	}
	query := url.Values{"challenge_id": {challenge.ID}, "answer": {answer}, "method": {challenge.Method}}
	code := session.authenticator.nextCode()
	status, err = session.call(http.MethodPost, path+"finish?"+query.Encode(), map[string]string{"code": code}, nil, "")
	if err == nil && status != http.StatusNoContent {
		err = fmt.Errorf("approval finish answered %d, wanted %d", status, http.StatusNoContent)
	}
	return err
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
