//go:build integration

package itstack

import (
	"crypto/ecdsa"
	"fmt"
)

type Origins struct {
	Issuer          string `json:"issuer"`
	Envoy           string `json:"envoy"`
	WebRedirect     string `json:"web_redirect"`
	WebBackChannel  string `json:"web_back_channel"`
	WebPostLogout   string `json:"web_post_logout"`
	UpstreamAddress string `json:"upstream_address"`
	AppsAddress     string `json:"apps_address"`
}

type Person struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	UserKey string `json:"user_key"`
}

type HostedApplication struct {
	ID   string `json:"id"`
	Host string `json:"host"`
}

type WebApplication struct {
	ID           string `json:"id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type PublicApplication struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id"`
}

type Resource struct {
	ID           string   `json:"id"`
	URI          string   `json:"uri"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
}

type SecretService struct {
	ID           string `json:"id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type KeyService struct {
	ID            string            `json:"id"`
	ClientID      string            `json:"client_id"`
	KeyID         string            `json:"key_id"`
	Algorithm     string            `json:"algorithm"`
	PrivateKeyPEM string            `json:"private_key_pkcs8_pem"`
	PrivateKey    *ecdsa.PrivateKey `json:"-"`
}

type Applications struct {
	Plain  HostedApplication `json:"plain"`
	Vault  HostedApplication `json:"vault"`
	Web    WebApplication    `json:"web"`
	Public PublicApplication `json:"public"`
}

type Resources struct {
	Vault  Resource `json:"vault"`
	Other  Resource `json:"other"`
	Target Resource `json:"target"`
}

type Services struct {
	Secret SecretService `json:"secret"`
	Key    KeyService    `json:"key"`
}

type World struct {
	Run          string            `json:"run"`
	Origins      Origins           `json:"origins"`
	Admin        Person            `json:"admin"`
	Applications Applications      `json:"applications"`
	Resources    Resources         `json:"resources"`
	Services     Services          `json:"services"`
	Scopes       map[string]string `json:"scopes"`
}

func (world *World) Scope(name string) string {
	scope, seeded := world.Scopes[name]
	if !seeded {
		panic(fmt.Sprintf("itstack: scope %q was not seeded", name))
	}
	return scope
}
