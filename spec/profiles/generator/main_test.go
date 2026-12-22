package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunCreatesTheOutputDirectory(t *testing.T) {
	output := filepath.Join(t.TempDir(), "nested", "profiles")
	if err := run(output); err != nil {
		t.Fatalf("run into a missing directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(output, "jwks.json")); err != nil {
		t.Fatalf("vector file was not written: %v", err)
	}
}
