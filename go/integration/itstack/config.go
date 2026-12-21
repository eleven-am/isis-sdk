//go:build integration

package itstack

import (
	"fmt"
	"os"
	"strings"
)

const AdminEmail = "admin@sdk.test"

const (
	WebRedirect     = "http://127.0.0.1:18091/callback"
	WebBackChannel  = "http://host.docker.internal:18091/backchannel"
	WebPostLogout   = "http://127.0.0.1:18091/signed-out"
	UpstreamAddress = "0.0.0.0:18090"
	AppsAddress     = "127.0.0.1:18091"
)

type Config struct {
	Issuer            string
	EnvoyURL          string
	AdminPasswordFile string
	TOTPFile          string
}

func ConfigFromEnv() (Config, bool) {
	issuer := os.Getenv("ISIS_SDK_IT_ISSUER")
	if issuer == "" {
		return Config{}, false
	}
	return Config{
		Issuer:            strings.TrimRight(issuer, "/"),
		EnvoyURL:          os.Getenv("ISIS_SDK_IT_ENVOY_URL"),
		AdminPasswordFile: os.Getenv("ISIS_SDK_IT_ADMIN_PASSWORD_FILE"),
		TOTPFile:          os.Getenv("ISIS_SDK_IT_TOTP_FILE"),
	}, true
}

func (config Config) adminPassword() (string, error) {
	raw, err := os.ReadFile(config.AdminPasswordFile)
	if err != nil {
		return "", fmt.Errorf("read the administrator password: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}
