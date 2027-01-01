package isis_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestVerifiedGateConfirmationVectors(t *testing.T) {
	var vectors struct {
		Issuer, Origin string
		ReturnTo       string `json:"return_to"`
		Now            int64
		Window         int64 `json:"window_seconds"`
		Cases          []struct {
			Name      string
			Claims    map[string]any
			Confirmed bool
			URL       string
		}
	}
	raw, err := os.ReadFile("../spec/vectors/v1/gate_confirmation.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	var origins = vectors.Cases[:0:0]
	extra, err := os.ReadFile("../spec/vectors/v1/gate_confirmation_origins.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(extra, &origins); err != nil {
		t.Fatal(err)
	}
	vectors.Cases = append(vectors.Cases, origins...)
	w := newWorld(t)
	gate := gateOf(t, w.issuer, vectors.Origin)
	for _, test := range vectors.Cases {
		t.Run(test.Name, func(t *testing.T) {
			test.Claims["sub"] = "subject"
			test.Claims["htm"] = "GET"
			if _, present := test.Claims["htu"]; !present {
				test.Claims["htu"] = vectors.Origin + "/"
			}
			request := httptest.NewRequest(http.MethodGet, vectors.Origin+"/", nil)
			request.Header.Set("X-Isis-Assertion", w.fake.StandardAssertion("isis-assertion+jwt", vectors.Origin, test.Claims))
			caller, err := gate.Verify(request)
			if err != nil {
				t.Fatal(err)
			}
			if got := caller.ConfirmedWithin(time.Duration(vectors.Window)*time.Second, time.Unix(vectors.Now, 0)); got != test.Confirmed {
				t.Errorf("confirmed = %v, want %v", got, test.Confirmed)
			}
			if got, want := caller.ConfirmURL(vectors.ReturnTo), strings.Replace(test.URL, vectors.Issuer, w.fake.URL(), 1); got != want {
				t.Errorf("confirm URL = %q, want %q", got, want)
			}
		})
	}
}

func TestDirectResourceTokenDoesNotProvideGateConfirmation(t *testing.T) {
	w := newWorld(t)
	token := w.fake.StandardAccessToken("at+jwt", resourceURI, map[string]any{
		"sub": "person", "subject_type": "user", "credential": "oauth", "client_id": "assistant",
		"confirmation_kind": "assistant", "passkey_confirmed_at": time.Now().Unix(),
	})
	caller, err := newResource(t, w).Verify(bearerRequest(token))
	if err != nil {
		t.Fatal(err)
	}
	if caller.ConfirmedWithin(time.Minute, time.Now()) || !caller.PasskeyConfirmedAt.IsZero() || caller.ConfirmURL() != "" {
		t.Fatal("direct Bearer token provided gate confirmation")
	}
}
