//go:build integration

package integration

import "testing"

func TestSeedStack(t *testing.T) {
	world := requireStack(t)
	if world.Admin.UserKey == "" || world.Services.Secret.ClientSecret == "" || world.Resources.Vault.ClientSecret == "" {
		t.Fatal("seeding produced no credentials")
	}
}
