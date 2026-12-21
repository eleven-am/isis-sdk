//go:build integration

package integration

import (
	"net/http"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

func TestEnvoyDeliversAVerifiableAssertionForAPerson(t *testing.T) {
	world := requireStack(t)
	seen := make(chan observed, 4)
	world.upstream(t, world.issuerFor(t), seen)
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, world.Origins.Envoy+"/photos", nil)
	request.Host = world.Applications.Plain.Host
	request.Header.Set("Authorization", "Bearer "+world.Admin.UserKey)
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		t.Fatalf("status %d", reply.StatusCode)
	}
	caller := awaitObserved(t, seen).caller
	if caller.Kind != isis.SubjectUser || caller.Credential != isis.CredentialUserKey || caller.Person == nil || caller.Person.Email != itstack.AdminEmail || !caller.Person.EmailVerified {
		t.Fatalf("unexpected caller %+v", caller)
	}
}

func TestEnvoyRefusesPlainHeadersAndMissingCredentials(t *testing.T) {
	world := requireStack(t)
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, world.Origins.Envoy+"/photos", nil)
	request.Host = world.Applications.Plain.Host
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an anonymous request answered %d", reply.StatusCode)
	}
}

func TestUpstreamRefusesForgedHeadersThatBypassTheProxy(t *testing.T) {
	world := requireStack(t)
	seen := make(chan observed, 1)
	world.upstream(t, world.issuerFor(t), seen)
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:18090/photos", nil)
	request.Host = world.Applications.Plain.Host
	request.Header.Set("X-Isis-User-Id", "someone")
	request.Header.Set("X-Isis-Subject-Type", "user")
	request.Header.Set("X-Isis-Scopes", "admin")
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusUnauthorized || len(seen) != 0 {
		t.Fatalf("status %d", reply.StatusCode)
	}
}
