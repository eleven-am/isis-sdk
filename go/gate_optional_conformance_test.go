package isis_test

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
)

type anonymousCase struct {
	Name    string            `json:"name"`
	Headers map[string]string `json:"headers"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Expect  string            `json:"expect"`
}

type anonymousVectors struct {
	IdentityHeaderNames []string        `json:"identity_header_names"`
	OptionalCases       []anonymousCase `json:"optional_cases"`
}

func TestConformanceOptionalGateFollowsTheAnonymousVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "spec", "vectors", "v1", "anonymous.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors anonymousVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	var clock time.Time
	for _, entry := range readVectors[vector](t, "negative.json") {
		if entry.Name == "bad_signature" {
			clock = entry.Verify.At
		}
	}
	if clock.IsZero() {
		t.Fatal("negative.json has no bad_signature case to take the clock from")
	}
	for _, entry := range vectors.OptionalCases {
		t.Run(entry.Name, func(t *testing.T) {
			request := httptest.NewRequest(entry.Method, entry.URL, nil)
			for name, value := range entry.Headers {
				request.Header.Set(name, value)
			}
			gate := gateOf(t, vectorIssuerAt(t, clock), "https://immich.example.test:8443")
			caller, present, err := gate.VerifyOptional(request)
			switch entry.Expect {
			case "anonymous":
				if err != nil || present {
					t.Fatalf("caller %+v present %v err %v, want anonymous", caller, present, err)
				}
			case "reject":
				if !errors.Is(err, isis.ErrInvalidToken) && !errors.Is(err, isis.ErrMalformed) || present {
					t.Fatalf("caller %+v present %v err %v, want ErrInvalidToken or ErrMalformed", caller, present, err)
				}
			default:
				t.Fatalf("unknown expectation %q", entry.Expect)
			}
		})
	}
}

func TestConformanceOptionalGateRejectsEachIdentityHeaderWithoutAnAssertion(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "spec", "vectors", "v1", "anonymous.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors anonymousVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.IdentityHeaderNames) == 0 {
		t.Fatal("anonymous.json lists no identity header names")
	}
	for _, name := range vectors.IdentityHeaderNames {
		if name == "x-isis-assertion" {
			continue
		}
		request := httptest.NewRequest("GET", "https://immich.example.test:8443/library", nil)
		request.Header.Set(name, "value")
		gate := gateOf(t, vectorIssuerAt(t, time.Now()), "https://immich.example.test:8443")
		if _, present, err := gate.VerifyOptional(request); !errors.Is(err, isis.ErrMalformed) || present {
			t.Errorf("%s: present %v err %v, want ErrMalformed", name, present, err)
		}
	}
}
