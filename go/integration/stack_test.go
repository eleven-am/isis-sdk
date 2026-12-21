//go:build integration

package integration

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/eleven-am/isis-sdk/go/integration/itstack"
)

type stack struct {
	*itstack.World
	config itstack.Config
}

var (
	seedOnce sync.Once
	seeded   *stack
)

func requireStack(t *testing.T) *stack {
	t.Helper()
	config, configured := itstack.ConfigFromEnv()
	if !configured {
		t.Skip("ISIS_SDK_IT_ISSUER is not set; see integration/README.md")
	}
	seedOnce.Do(func() {
		world, err := itstack.Seed(config)
		if err != nil {
			t.Error(err)
			return
		}
		seeded = &stack{World: world, config: config}
	})
	if seeded == nil {
		t.Fatal("seeding the isis stack failed in an earlier test")
	}
	return seeded
}

func (world *stack) signedInBrowser(t *testing.T) *itstack.Session {
	t.Helper()
	browser, err := itstack.OpenBrowser(world.config, filepath.Join(t.TempDir(), "jar.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := browser.SignIn(); err != nil {
		t.Fatal(err)
	}
	return browser
}
