//go:build integration

package itstack

import (
	"strings"
	"testing"
)

func TestScopeReturnsSeededName(t *testing.T) {
	world := &World{Scopes: map[string]string{"things.read": "vault:things.read"}}

	if got := world.Scope("things.read"); got != "vault:things.read" {
		t.Fatalf("Scope = %q", got)
	}
}

func TestScopePanicsForUnseededName(t *testing.T) {
	world := &World{Scopes: map[string]string{}}

	defer func() {
		message, _ := recover().(string)
		if !strings.Contains(message, "things.read") {
			t.Fatalf("panic = %q, want it to name the scope", message)
		}
	}()
	world.Scope("things.read")
}
