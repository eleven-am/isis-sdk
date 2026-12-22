package isis_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestResourceRefusesAnyIdentityTokenClaimOnAnAccessToken(t *testing.T) {
	for _, claim := range []string{"nonce", "at_hash", "c_hash"} {
		for name, world := range map[string]world{
			"isis":     newWorld(t),
			"standard": standardWorld(t, "at+jwt"),
		} {
			t.Run(name+" "+claim, func(t *testing.T) {
				claims := world.fake.StandardClaims(resourceURI, time.Hour)
				claims["sub"], claims["subject_type"], claims[claim] = "user-1", "user", "x"
				_, err := plainResource(t, world, "").Verify(bearerRequest(world.fake.Sign("at+jwt", claims)))
				if !errors.Is(err, isis.ErrMalformed) {
					t.Fatalf("an access token carrying %s was accepted: %v", claim, err)
				}
			})
		}
	}
}

func isisWorld(t *testing.T) world { return newWorld(t) }

func introspectedAs(w world, extra map[string]any, remove ...string) func(string) map[string]any {
	return func(string) map[string]any {
		response := map[string]any{"active": true, "iss": w.fake.URL(), "aud": resourceURI, "sub": "user-1", "subject_type": "user"}
		for name, value := range extra {
			response[name] = value
		}
		for _, name := range remove {
			delete(response, name)
		}
		return response
	}
}

func TestIntrospectionIssuerIsRequiredUnderIsisAndOptionalUnderStandard(t *testing.T) {
	cases := []struct {
		name     string
		world    func(*testing.T) world
		extra    map[string]any
		remove   []string
		accepted bool
	}{
		{"isis without iss", isisWorld, nil, []string{"iss"}, false},
		{"isis with null iss", isisWorld, map[string]any{"iss": nil}, nil, false},
		{"isis with the issuer", isisWorld, nil, nil, true},
		{"standard with a null iss", func(t *testing.T) world { return standardWorld(t, "at+jwt") }, map[string]any{"iss": nil}, nil, true},
		{"isis with another issuer", isisWorld, map[string]any{"iss": "https://evil.example.test"}, nil, false},
		{"standard without iss", func(t *testing.T) world { return standardWorld(t, "at+jwt") }, nil, []string{"iss"}, true},
		{"standard with an empty iss", func(t *testing.T) world { return standardWorld(t, "at+jwt") }, map[string]any{"iss": ""}, nil, false},
		{"standard with another issuer", func(t *testing.T) world { return standardWorld(t, "at+jwt") }, map[string]any{"iss": "https://evil.example.test"}, nil, false},
	}
	for _, entry := range cases {
		t.Run(entry.name, func(t *testing.T) {
			w := entry.world(t)
			resource := introspectingResource(t, w, introspectedAs(w, entry.extra, entry.remove...))
			_, err := resource.Verify(bearerRequest("opaque"))
			switch {
			case entry.accepted && err != nil:
				t.Fatal(err)
			case !entry.accepted && !errors.Is(err, isis.ErrIssuerMismatch):
				t.Fatalf("refused for the wrong reason or accepted: %v", err)
			}
		})
	}
}

func TestOnlyThreeNonEmptySegmentsAreACompactJWS(t *testing.T) {
	for _, token := range []string{"a.b.", "a..c", ".b.c", "a.b", "abc", "a.b.c.d", "a.b.c=", "a.b.c d"} {
		t.Run(token, func(t *testing.T) {
			w := newWorld(t)
			var inspected []string
			resource := introspectingResource(t, w, func(presented string) map[string]any {
				inspected = append(inspected, presented)
				return introspectedAs(w, nil)(presented)
			})
			request := bearerRequest("")
			request.Header.Set("Authorization", "Bearer "+token)
			if _, err := resource.Verify(request); err != nil {
				t.Fatalf("%q was not handled as opaque: %v", token, err)
			}
			if len(inspected) == 0 {
				t.Fatalf("%q never reached introspection", token)
			}
		})
	}
}

func TestResourceAudienceDefaultsToTheURIWhenEmpty(t *testing.T) {
	w := newWorld(t)
	resource := plainResource(t, w, "")
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: userCaller()})
	if _, err := resource.Verify(bearerRequest(token)); err != nil {
		t.Fatalf("an empty audience did not fall back to the URI: %v", err)
	}
}

func TestStandardGateNeedsAnAudience(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(pomeriumProfile(t)))
	if _, err := w.issuer.Gate(""); err == nil {
		t.Fatal("a gate was built without an audience")
	}
}

func TestAProfileThatDidNotComeFromTheConstructorsIsRefused(t *testing.T) {
	metadata := isis.IssuerMetadata{Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks"}
	if _, err := isis.NewIssuer(metadata, isis.WithProfile(isis.Profile{})); err == nil {
		t.Fatal("a zero Profile was accepted")
	}
	if _, err := isis.NewIssuer(metadata, isis.WithProfile(isis.ProfileIsis())); err != nil {
		t.Fatal(err)
	}
}

func TestGenericAndConfiguredTokenTypesFollowMediaTypeRules(t *testing.T) {
	cases := []struct {
		profileType string
		tokenType   string
		accepted    bool
	}{
		{"JWT", "application/jwt", true},
		{"JWT", "Application/JWT", true},
		{"jwt", "", true},
		{"application/jwt", "JWT", true},
		{"JWT", "application/at+jwt", false},
		{"application/at+jwt", "at+jwt", true},
		{"application/at+jwt", "AT+JWT", true},
		{"AT+JWT", "application/at+jwt", true},
		{"at+jwt", "", false},
	}
	for _, entry := range cases {
		t.Run(entry.profileType+" accepts "+entry.tokenType, func(t *testing.T) {
			w := standardWorld(t, entry.profileType)
			token := w.fake.StandardAccessToken(entry.tokenType, resourceURI, map[string]any{"sub": "user-1"})
			_, err := plainResource(t, w, "").Verify(bearerRequest(token))
			if entry.accepted && err != nil {
				t.Fatal(err)
			}
			if !entry.accepted && !errors.Is(err, isis.ErrWrongType) {
				t.Fatalf("accepted or refused for the wrong reason: %v", err)
			}
		})
	}
}

type publishedKeys struct {
	keys    []*ecdsa.PrivateKey
	servers *httptest.Server
}

func publishKeys(t *testing.T, count int) publishedKeys {
	t.Helper()
	published := publishedKeys{}
	var set jose.JSONWebKeySet
	for position := range count {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		published.keys = append(published.keys, key)
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: key.Public(), KeyID: "key-" + string(rune('a'+position)), Algorithm: "ES256", Use: "sig"})
	}
	published.servers = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(response).Encode(set)
	}))
	t.Cleanup(published.servers.Close)
	return published
}

func (published publishedKeys) token(t *testing.T, which int, keyID string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: published.keys[which], KeyID: keyID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{Issuer: "https://idp.example.test", Audience: jwt.Audience{resourceURI}, Subject: "user-1", IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour))}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestAKeyIDIsRequiredOnlyWhenTheKeySetHoldsSeveralKeys(t *testing.T) {
	cases := []struct {
		name     string
		keys     int
		keyID    string
		accepted bool
	}{
		{"a single key and no kid", 1, "", true},
		{"a single key and its kid", 1, "key-a", true},
		{"a single key and another kid", 1, "key-z", false},
		{"several keys and no kid", 2, "", false},
		{"several keys and the kid", 2, "key-b", true},
	}
	for _, entry := range cases {
		t.Run(entry.name, func(t *testing.T) {
			published := publishKeys(t, entry.keys)
			issuer, err := isis.NewIssuer(
				isis.IssuerMetadata{Issuer: "https://idp.example.test", JWKSURI: published.servers.URL, SigningAlgorithms: []string{"ES256"}},
				isis.WithAllowInsecureRequests(), isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{"JWT"}})),
			)
			if err != nil {
				t.Fatal(err)
			}
			resource, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resource.Verify(bearerRequest(published.token(t, entry.keys-1, entry.keyID)))
			switch {
			case entry.accepted && err != nil:
				t.Fatal(err)
			case !entry.accepted && !errors.Is(err, isis.ErrSignature):
				t.Fatalf("accepted or refused for the wrong reason: %v", err)
			}
		})
	}
}

func (published publishedKeys) tokenWithHeader(t *testing.T, which int, header map[string]any) string {
	t.Helper()
	encode := func(value any) string {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(encoded)
	}
	now := time.Now()
	signingInput := encode(header) + "." + encode(map[string]any{"iss": "https://idp.example.test", "aud": resourceURI, "sub": "user-1", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, published.keys[which], digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestStandardTreatsAnEmptyKeyIDAndANullTypeAsAbsent(t *testing.T) {
	cases := []struct {
		name        string
		keys        int
		accessType  string
		header      map[string]any
		wantFailure error
	}{
		{"a single key and an empty kid", 1, "JWT", map[string]any{"alg": "ES256", "kid": ""}, nil},
		{"several keys and an empty kid", 2, "JWT", map[string]any{"alg": "ES256", "kid": ""}, isis.ErrSignature},
		{"a null typ for the generic type", 1, "JWT", map[string]any{"alg": "ES256", "typ": nil}, nil},
		{"a null typ for a specific type", 1, "at+jwt", map[string]any{"alg": "ES256", "typ": nil}, isis.ErrWrongType},
	}
	for _, entry := range cases {
		t.Run(entry.name, func(t *testing.T) {
			published := publishKeys(t, entry.keys)
			issuer, err := isis.NewIssuer(
				isis.IssuerMetadata{Issuer: "https://idp.example.test", JWKSURI: published.servers.URL, SigningAlgorithms: []string{"ES256"}},
				isis.WithAllowInsecureRequests(), isis.WithProfile(mustStandard(t, isis.StandardProfile{AccessTokenTypes: []string{entry.accessType}})),
			)
			if err != nil {
				t.Fatal(err)
			}
			resource, err := issuer.Resource(isis.ResourceConfig{URI: resourceURI})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resource.Verify(bearerRequest(published.tokenWithHeader(t, entry.keys-1, entry.header)))
			if !errors.Is(err, entry.wantFailure) {
				t.Fatalf("got %v, want %v", err, entry.wantFailure)
			}
		})
	}
}
