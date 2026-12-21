//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	isis "github.com/eleven-am/isis-sdk/go"
)

func (world *stack) serviceWith(t *testing.T, issuer *isis.Issuer, auth isis.ClientAuth, id string, dpop *ecdsa.PrivateKey) *isis.ServiceClient {
	t.Helper()
	config := isis.ServiceConfig{ClientID: id, Auth: auth}
	if dpop != nil {
		config.DPoPKey = dpop
	}
	service, err := issuer.Service(config)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (world *stack) resourceFor(t *testing.T, issuer *isis.Issuer, introspect bool) *isis.Resource {
	t.Helper()
	config := isis.ResourceConfig{URI: world.Resources.Vault.URI}
	if introspect {
		config.Introspection = &isis.Introspection{ClientID: world.Resources.Vault.ClientID, Auth: isis.ClientSecret(world.Resources.Vault.ClientSecret)}
	}
	resource, err := issuer.Resource(config)
	if err != nil {
		t.Fatal(err)
	}
	return resource
}

func bearerRequestFor(t *testing.T, target string, token string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return request
}

func TestClientCredentialsWithASecretVerifiesLocallyAndByIntrospection(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	service := world.serviceWith(t, issuer, isis.ClientSecret(world.Services.Secret.ClientSecret), world.Services.Secret.ClientID, nil)
	token, err := service.TokenSource(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Token()
	if err != nil {
		t.Fatal(err)
	}
	if token.Type() != "Bearer" {
		t.Fatalf("token type %q", token.Type())
	}
	for _, introspect := range []bool{false, true} {
		caller, err := world.resourceFor(t, issuer, introspect).Verify(bearerRequestFor(t, world.Resources.Vault.URI+"/things", token.AccessToken))
		if err != nil {
			t.Fatalf("introspect=%v: %v", introspect, err)
		}
		if caller.Kind != isis.SubjectService || caller.ClientID != world.Services.Secret.ClientID || caller.Credential != isis.CredentialOAuth || !caller.HasScope(world.Scope("things.read")) || caller.Service != nil && caller.Service.OwnerID == "" {
			t.Fatalf("introspect=%v: unexpected caller %+v", introspect, caller)
		}
	}
}

func TestIntrospectionRefusesATokenForAnotherResource(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	service := world.serviceWith(t, issuer, isis.ClientSecret(world.Services.Secret.ClientSecret), world.Services.Secret.ClientID, nil)
	token, err := service.TokenSource(t.Context(), world.Resources.Vault.URI).Token()
	if err != nil {
		t.Fatal(err)
	}
	other, err := issuer.Resource(isis.ResourceConfig{URI: world.Resources.Other.URI, Introspection: &isis.Introspection{ClientID: world.Resources.Other.ClientID, Auth: isis.ClientSecret(world.Resources.Other.ClientSecret)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(bearerRequestFor(t, world.Resources.Other.URI, token.AccessToken)); err == nil {
		t.Fatal("a token for one resource was accepted by another")
	}
}

func TestClientCredentialsWithAPrivateKeyJWT(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	service := world.serviceWith(t, issuer, isis.PrivateKey(world.Services.Key.PrivateKey, "sdk-it"), world.Services.Key.ClientID, nil)
	for range 2 {
		token, err := service.TokenSource(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Token()
		if err != nil {
			t.Fatal(err)
		}
		caller, err := world.resourceFor(t, issuer, true).Verify(bearerRequestFor(t, world.Resources.Vault.URI, token.AccessToken))
		if err != nil || caller.ClientID != world.Services.Key.ClientID {
			t.Fatalf("caller %+v, err %v", caller, err)
		}
	}
}

func TestPrivateKeyJWTIsRefusedWithTheWrongKey(t *testing.T) {
	world := requireStack(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := world.serviceWith(t, world.issuerFor(t), isis.PrivateKey(stranger, "sdk-it"), world.Services.Key.ClientID, nil)
	_, err = service.TokenSource(t.Context(), world.Resources.Vault.URI).Token()
	var failure *isis.OAuthError
	if !asOAuth(err, &failure) || failure.Code != "invalid_client" {
		t.Fatalf("expected invalid_client, got %v", err)
	}
}

func TestDPoPBoundTokenReachesTheGateThroughEnvoy(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	seen := make(chan observed, 4)
	world.upstream(t, issuer, seen)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := world.serviceWith(t, issuer, isis.ClientSecret(world.Services.Secret.ClientSecret), world.Services.Secret.ClientID, key)
	token, err := service.TokenSource(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Token()
	if err != nil {
		t.Fatal(err)
	}
	if token.Type() != "DPoP" {
		t.Fatalf("token type %q", token.Type())
	}
	reply, err := service.Client(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Get(world.Resources.Vault.URI + "/things")
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		t.Fatalf("status %d", reply.StatusCode)
	}
	if caller := awaitObserved(t, seen).caller; caller.Kind != isis.SubjectService || caller.ClientID != world.Services.Secret.ClientID {
		t.Fatalf("unexpected caller %+v", caller)
	}
	resource := world.resourceFor(t, issuer, false)
	if _, err := resource.Verify(bearerRequestFor(t, world.Resources.Vault.URI, token.AccessToken)); err == nil {
		t.Fatal("a DPoP-bound token was accepted as a bearer token")
	}
}

func TestServiceCallsAPasskeyProtectedHostedAPIThroughEnvoy(t *testing.T) {
	world := requireStack(t)
	issuer := world.issuerFor(t)
	seen := make(chan observed, 4)
	world.upstream(t, issuer, seen)
	service := world.serviceWith(t, issuer, isis.ClientSecret(world.Services.Secret.ClientSecret), world.Services.Secret.ClientID, nil)
	reply, err := service.Client(t.Context(), world.Resources.Vault.URI, world.Scope("things.read")).Get(world.Resources.Vault.URI + "/things")
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		t.Fatalf("status %d", reply.StatusCode)
	}
	caller := awaitObserved(t, seen).caller
	if caller.Kind != isis.SubjectService || caller.Credential != isis.CredentialOAuth || caller.Service == nil || !strings.HasPrefix(caller.Service.Slug, "secret-service") {
		t.Fatalf("unexpected caller %+v", caller)
	}
}

func TestEnvoyChallengesAnAnonymousCallerOfAHostedAPI(t *testing.T) {
	world := requireStack(t)
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, world.Origins.Envoy+"/api/things", nil)
	request.Host = world.Applications.Vault.Host
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusUnauthorized || !strings.Contains(reply.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("status %d challenge %q", reply.StatusCode, reply.Header.Get("WWW-Authenticate"))
	}
}
