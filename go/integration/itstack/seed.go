//go:build integration

package itstack

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"

	jose "github.com/go-jose/go-jose/v4"
)

const keyServiceKeyID = "sdk-it"

type created struct {
	ID string `json:"id"`
}

type seeder struct {
	admin *Session
	run   string
	world *World
}

func Seed(config Config) (*World, error) {
	admin, err := NewSession(config)
	if err != nil {
		return nil, err
	}
	if err := admin.SignIn(); err != nil {
		return nil, err
	}
	if err := admin.Confirm(); err != nil {
		return nil, err
	}
	run, err := randomSuffix()
	if err != nil {
		return nil, err
	}
	world := &World{Run: run, Origins: originsOf(config), Scopes: map[string]string{}}
	if err := (&seeder{admin: admin, run: run, world: world}).populate(); err != nil {
		return nil, err
	}
	return world, nil
}

func originsOf(config Config) Origins {
	return Origins{
		Issuer: config.Issuer, Envoy: config.EnvoyURL, WebRedirect: WebRedirect, WebBackChannel: WebBackChannel,
		WebPostLogout: WebPostLogout, UpstreamAddress: UpstreamAddress, AppsAddress: AppsAddress,
	}
}

func (seeder *seeder) populate() error {
	steps := []func() error{
		seeder.createAdmin, seeder.createHostedApplications, seeder.createWebApplication, seeder.createPublicApplication,
		seeder.createResources,
		seeder.createGroup, seeder.createServices, seeder.registerServiceKey, seeder.delegateOtherToTarget, seeder.issueUserKey,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func (seeder *seeder) scope(name string) string {
	scope := "s" + seeder.run + "." + name
	seeder.world.Scopes[name] = scope
	return scope
}

func (seeder *seeder) createAdmin() error {
	var me created
	if err := seeder.admin.Must(http.MethodGet, "/api/me", nil, &me, http.StatusOK); err != nil {
		return err
	}
	seeder.world.Admin = Person{ID: me.ID, Email: AdminEmail}
	return nil
}

func (seeder *seeder) createHostedApplications() error {
	plainHost, vaultHost := "app-"+seeder.run+".sdk.test", "vault-"+seeder.run+".sdk.test"
	plain, err := seeder.createEnvoyApplication("Plain app "+seeder.run, "plain-"+seeder.run, plainHost, false)
	if err != nil {
		return err
	}
	vault, err := seeder.createEnvoyApplication("Vault app "+seeder.run, "vault-"+seeder.run, vaultHost, true)
	if err != nil {
		return err
	}
	seeder.world.Applications.Plain, seeder.world.Applications.Vault = plain, vault
	return nil
}

func (seeder *seeder) createEnvoyApplication(name string, slug string, host string, passkey bool) (HostedApplication, error) {
	var result struct {
		Application created `json:"application"`
	}
	body := map[string]any{"name": name, "slug": slug, "integration": "ENVOY", "address": "https://" + host, "require_passkey": passkey}
	err := seeder.admin.Must(http.MethodPost, "/api/admin/applications", body, &result, http.StatusCreated)
	return HostedApplication{ID: result.Application.ID, Host: host}, err
}

func (seeder *seeder) createWebApplication() error {
	var result struct {
		Application created `json:"application"`
		ClientID    string  `json:"client_id"`
		Secret      string  `json:"client_secret"`
	}
	body := map[string]any{
		"name": "SDK web " + seeder.run, "slug": "sdk-web-" + seeder.run, "integration": "OIDC", "client_id": "sdk-web-" + seeder.run,
		"redirect_uris": []string{WebRedirect}, "post_logout_redirect_uris": []string{WebPostLogout},
	}
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/applications", body, &result, http.StatusCreated); err != nil {
		return err
	}
	seeder.world.Applications.Web = WebApplication{ID: result.Application.ID, ClientID: result.ClientID, ClientSecret: result.Secret}
	logout := map[string]any{"trusted": true, "backchannel_logout_uri": WebBackChannel, "backchannel_logout_session_required": true}
	return seeder.admin.Must(http.MethodPatch, "/api/admin/applications/"+result.Application.ID, logout, nil, http.StatusOK)
}

func (seeder *seeder) createPublicApplication() error {
	var result struct {
		Application created `json:"application"`
		ClientID    string  `json:"client_id"`
	}
	body := map[string]any{
		"name": "SDK public " + seeder.run, "slug": "sdk-public-" + seeder.run, "integration": "OIDC", "client_id": "sdk-public-" + seeder.run,
		"redirect_uris": []string{WebRedirect}, "public_client": true,
	}
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/applications", body, &result, http.StatusCreated); err != nil {
		return err
	}
	seeder.world.Applications.Public = PublicApplication{ID: result.Application.ID, ClientID: result.ClientID}
	return seeder.admin.Must(http.MethodPatch, "/api/admin/applications/"+result.Application.ID, map[string]any{"trusted": true}, nil, http.StatusOK)
}

func (seeder *seeder) createResources() error {
	var err error
	resources := &seeder.world.Resources
	if resources.Vault, err = seeder.createResource("Vault API "+seeder.run, "https://vault-"+seeder.run+".sdk.test/api", "things.read", "things.write"); err != nil {
		return err
	}
	if resources.Other, err = seeder.createResource("Other API "+seeder.run, "https://other-"+seeder.run+".sdk.test/api", "other.read"); err != nil {
		return err
	}
	resources.Target, err = seeder.createResource("Target API "+seeder.run, "https://target-"+seeder.run+".sdk.test/api", "target.read")
	return err
}

func (seeder *seeder) createResource(name string, uri string, scopeNames ...string) (Resource, error) {
	var resource created
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/resources", map[string]any{"name": name, "resource_uri": uri}, &resource, http.StatusCreated); err != nil {
		return Resource{}, err
	}
	scopes := make([]string, 0, len(scopeNames))
	declared := make([]map[string]any, 0, len(scopeNames))
	for _, scopeName := range scopeNames {
		scope := seeder.scope(scopeName)
		scopes = append(scopes, scope)
		declared = append(declared, map[string]any{"name": scope, "title": scope, "selectable": true})
	}
	if err := seeder.admin.Must(http.MethodPut, "/api/admin/resources/"+resource.ID+"/scopes", map[string]any{"scopes": declared}, nil, http.StatusOK); err != nil {
		return Resource{}, err
	}
	var issued struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/resources/"+resource.ID+"/introspection-secret", nil, &issued, http.StatusOK); err != nil {
		return Resource{}, err
	}
	return Resource{ID: resource.ID, URI: uri, ClientID: issued.ClientID, ClientSecret: issued.ClientSecret, Scopes: scopes}, nil
}

func (seeder *seeder) createGroup() error {
	applications, resources := seeder.world.Applications, seeder.world.Resources
	ids := []string{applications.Plain.ID, applications.Vault.ID, applications.Web.ID, applications.Public.ID, resources.Vault.ID, resources.Other.ID, resources.Target.ID}
	body := map[string]any{"name": "staff " + seeder.run, "member_ids": []string{seeder.world.Admin.ID}, "application_ids": ids}
	return seeder.admin.Must(http.MethodPost, "/api/admin/groups", body, nil, http.StatusCreated)
}

func (seeder *seeder) createServices() error {
	hosted := []string{seeder.world.Applications.Plain.ID, seeder.world.Applications.Vault.ID}
	secret, err := seeder.createService("Secret service "+seeder.run, hosted)
	if err != nil {
		return err
	}
	key, err := seeder.createService("Key service "+seeder.run, hosted)
	if err != nil {
		return err
	}
	seeder.world.Services.Secret = SecretService{ID: secret.id, ClientID: secret.clientID, ClientSecret: secret.secret}
	seeder.world.Services.Key = KeyService{ID: key.id, ClientID: key.clientID, KeyID: keyServiceKeyID, Algorithm: "ES256"}
	return nil
}

type issuedService struct {
	id       string
	clientID string
	secret   string
}

func (seeder *seeder) createService(name string, applicationIDs []string) (issuedService, error) {
	var result struct {
		Service created `json:"service"`
		Issued  struct {
			ClientID string `json:"client_id"`
			Value    string `json:"value"`
		} `json:"issued_secret"`
	}
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/services", map[string]any{"name": name, "application_ids": applicationIDs}, &result, http.StatusCreated); err != nil {
		return issuedService{}, err
	}
	access := map[string]any{"application_id": seeder.world.Resources.Vault.ID, "scopes": []string{seeder.scope("things.read")}}
	if err := seeder.admin.Must(http.MethodPost, "/api/admin/services/"+result.Service.ID+"/access", access, nil, http.StatusNoContent); err != nil {
		return issuedService{}, err
	}
	return issuedService{id: result.Service.ID, clientID: result.Issued.ClientID, secret: result.Issued.Value}, nil
}

func (seeder *seeder) registerServiceKey() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	public := jose.JSONWebKey{Key: &key.PublicKey, KeyID: keyServiceKeyID, Algorithm: "ES256", Use: "sig"}
	encoded, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyService := &seeder.world.Services.Key
	keyService.PrivateKey = key
	keyService.PrivateKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	body := map[string]any{
		"method": "private_key_jwt", "signing_algorithm": "ES256", "jwks_uri": "", "jwks": string(encoded), "key_ids": []any{},
		"request_object_signing_alg": "", "require_signed_requests": false, "require_pushed_requests": false, "dpop_bound_access_tokens": false,
	}
	return seeder.admin.Must(http.MethodPut, "/api/admin/services/"+keyService.ID+"/client-authentication", body, nil, http.StatusNoContent)
}

func (seeder *seeder) delegateOtherToTarget() error {
	resources := seeder.world.Resources
	body := map[string]any{"scopes": resources.Target.Scopes}
	return seeder.admin.Must(http.MethodPut, "/api/admin/resources/"+resources.Other.ID+"/delegations/"+resources.Target.ID, body, nil, http.StatusOK)
}

func (seeder *seeder) issueUserKey() error {
	var issued struct {
		Secret string `json:"secret"`
	}
	if err := seeder.admin.Must(http.MethodPost, "/api/account/keys", map[string]any{"label": "sdk integration"}, &issued, http.StatusCreated); err != nil {
		return err
	}
	seeder.world.Admin.UserKey = issued.Secret
	return nil
}

func randomSuffix() (string, error) {
	buffer := make([]byte, 3)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("random run suffix: %w", err)
	}
	return hex.EncodeToString(buffer), nil
}
