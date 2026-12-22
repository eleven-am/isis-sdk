package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"
)

func main() {
	output := flag.String("out", "../v1", "directory receiving the vector files")
	flag.Parse()
	if err := run(*output); err != nil {
		log.Fatal(err)
	}
}

func run(output string) error {
	ring, err := loadKeyring()
	if err != nil {
		return err
	}
	files := []struct {
		name  string
		value any
	}{
		{"jwks.json", map[string]any{"keys": ring.publicKeys()}},
		{"profiles.json", profiles},
		{"positive.json", positiveCases(ring)},
		{"negative.json", negativeCases(ring)},
		{"groups.json", groupsCases()},
		{"client-auth.json", clientAuthCases()},
		{"discovery.json", discoveryCases()},
		{"configuration.json", configurationCases()},
		{"authorization.json", authorizationCases()},
		{"token-response.json", tokenResponseCases()},
		{"token-request.json", tokenRequestCases()},
		{"refresh.json", refreshCases(ring)},
		{"challenges.json", challengeCases()},
		{"logout.json", logoutCases(ring)},
		{"userinfo.json", userInfoCases()},
	}
	if err := os.MkdirAll(output, 0o755); err != nil {
		return err
	}
	for _, file := range files {
		if err := writeJSON(filepath.Join(output, file.name), file.value); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(path string, value any) error {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return err
	}
	return os.WriteFile(path, encoded.Bytes(), 0o644)
}
