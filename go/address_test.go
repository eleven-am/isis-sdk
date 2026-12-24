package isis_test

import (
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
)

func TestCanonicalOrigin(t *testing.T) {
	cases := map[string]string{
		"HTTPS://App.Example.com:443/": "https://app.example.com",
		"http://app.example.com:8080":  "http://app.example.com:8080",
		"null":                         "null",
	}
	for raw, want := range cases {
		if got := isis.CanonicalOrigin(raw); got != want {
			t.Errorf("CanonicalOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
