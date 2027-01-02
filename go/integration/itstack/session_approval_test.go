//go:build integration

package itstack

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSeedMutationUsesOneExactApproval(t *testing.T) {
	const (
		mutation = "/api/admin/applications"
		decision = "/api/approvals/test-request/decision/"
	)
	var requests int
	var frozen string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch requests {
		case 1:
			frozen = string(body)
			if r.URL.Path != mutation || r.Header.Get("X-Isis-Approval") != "" {
				t.Error("initial mutation was not unapproved")
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"approval_required","approval":{"id":"test-request","snapshot":"frozen-snapshot"}}`)
		case 2:
			var input map[string]string
			if r.URL.Path != decision+"begin" || json.Unmarshal(body, &input) != nil ||
				input["answer"] != "approved" || input["snapshot"] != "frozen-snapshot" {
				t.Error("approval begin did not bind the exact snapshot")
			}
			_, _ = io.WriteString(w, `{"challenge_id":"test-challenge","method":"totp"}`)
		case 3:
			var input map[string]string
			if r.URL.Path != decision+"finish" || r.URL.Query().Get("challenge_id") != "test-challenge" ||
				r.URL.Query().Get("method") != "totp" || r.URL.Query().Get("answer") != "approved" ||
				json.Unmarshal(body, &input) != nil || len(input["code"]) != 6 {
				t.Error("approval finish did not prove the same challenge")
			}
			w.WriteHeader(http.StatusNoContent)
		case 4:
			if r.URL.Path != mutation || r.Header.Get("X-Isis-Approval") != "test-request" || string(body) != frozen {
				t.Error("resumed mutation changed its authority or input")
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"test-app"}`)
		default:
			t.Error("mutation retried unexpectedly")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	client := Session{config: Config{Issuer: server.URL}, client: server.Client(), authenticator: &authenticator{key: []byte("fixture")}}
	var result created
	if err := client.Must(http.MethodPost, mutation, map[string]string{"name": "Fixture"}, &result, http.StatusCreated); err != nil || result.ID != "test-app" {
		t.Fatalf("approved mutation failed: %v", err)
	}
}
