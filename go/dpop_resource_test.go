package isis_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const proofTarget = resourceURI + "/things"

func dpopRequest(token string, proof string) *http.Request {
	request := bearerRequest("")
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set("DPoP", proof)
	return request
}

func TestResourceAcceptsATokenBoundToTheKeyThatSignedTheProof(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller(), Thumbprint: isistest.ProofThumbprint(t, key)})
	proof := isistest.SignDPoPProof(t, isistest.ProofSpec{Key: key, Method: http.MethodGet, URL: proofTarget, AccessToken: token, IssuedAt: time.Now()})
	caller, err := newResource(t, w).Verify(dpopRequest(token, proof))
	if err != nil {
		t.Fatalf("a bound token with a valid proof was refused: %v", err)
	}
	if caller.Subject != "user-1" {
		t.Fatalf("caller %+v", caller)
	}
}

func boundToken(t *testing.T, w world, key *ecdsa.PrivateKey) string {
	t.Helper()
	return w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller(), Thumbprint: isistest.ProofThumbprint(t, key)})
}

func proofFor(t *testing.T, key *ecdsa.PrivateKey, token string, target string) string {
	t.Helper()
	return isistest.SignDPoPProof(t, isistest.ProofSpec{Key: key, Method: http.MethodGet, URL: target, AccessToken: token})
}

func TestResourceRefusesAProofItHasAlreadySeen(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	proof := proofFor(t, key, token, proofTarget)
	resource := newResource(t, w)
	if _, err := resource.Verify(dpopRequest(token, proof)); err != nil {
		t.Fatal(err)
	}
	if _, err := resource.Verify(dpopRequest(token, proof)); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("a replayed proof was accepted: %v", err)
	}
}

func TestResourcesOfOneProcessShareOneReplayStore(t *testing.T) {
	w := newWorld(t)
	second, err := isis.Discover(context.Background(), w.fake.URL(), isis.WithHTTPClient(w.fake.HTTPClient()), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	otherResource, err := second.Resource(isis.ResourceConfig{URI: resourceURI})
	if err != nil {
		t.Fatal(err)
	}
	key := ecKey(t)
	token := boundToken(t, w, key)
	proof := proofFor(t, key, token, proofTarget)
	if _, err := newResource(t, w).Verify(dpopRequest(token, proof)); err != nil {
		t.Fatal(err)
	}
	if _, err := otherResource.Verify(dpopRequest(token, proof)); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("a proof replayed through another issuer was accepted: %v", err)
	}
}

func TestResourceRefusesAProofSignedByAnotherKey(t *testing.T) {
	w := newWorld(t)
	token := boundToken(t, w, ecKey(t))
	proof := proofFor(t, ecKey(t), token, proofTarget)
	if _, err := newResource(t, w).Verify(dpopRequest(token, proof)); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("a proof from a key the token is not bound to was accepted: %v", err)
	}
}

func TestResourceRefusesTheDPoPSchemeForATokenThatIsNotBound(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	_, err := newResource(t, w).Verify(dpopRequest(token, proofFor(t, key, token, proofTarget)))
	if !errors.Is(err, isis.ErrInvalidToken) || errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("expected a plain invalid token, got %v", err)
	}
}

func TestResourceRefusesMoreThanOneProofHeader(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	request := dpopRequest(token, proofFor(t, key, token, proofTarget))
	request.Header.Add("DPoP", proofFor(t, key, token, proofTarget))
	if _, err := newResource(t, w).Verify(request); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("two proof headers were accepted: %v", err)
	}
}

type refusalSetup struct {
	resource     *isis.Resource
	request      *http.Request
	requirements []isis.Requirement
}

func TestEveryRefusalCarriesTheSameStatusAndChallengeLines(t *testing.T) {
	const algs = `algs="ES256 RS256 EdDSA", `
	dpopInvalidToken := `DPoP error="invalid_token", ` + algs + wantMetadata
	cases := map[string]struct {
		setup  func(t *testing.T) refusalSetup
		status int
		want   []string
	}{
		"no credential": {func(t *testing.T) refusalSetup {
			return refusalSetup{newResource(t, newWorld(t)), bearerRequest(""), nil}
		}, http.StatusUnauthorized, []string{"Bearer " + wantMetadata, "DPoP " + algs + wantMetadata}},
		"invalid token under Bearer": {func(t *testing.T) refusalSetup {
			return refusalSetup{newResource(t, newWorld(t)), bearerRequest("garbage"), nil}
		}, http.StatusUnauthorized, []string{`Bearer error="invalid_token", ` + wantMetadata}},
		"invalid token under DPoP": {func(t *testing.T) refusalSetup {
			return refusalSetup{newResource(t, newWorld(t)), dpopRequest("garbage", "garbage"), nil}
		}, http.StatusUnauthorized, []string{dpopInvalidToken}},
		"DPoP scheme with an unbound token": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
			return refusalSetup{newResource(t, w), dpopRequest(token, proofFor(t, ecKey(t), token, proofTarget)), nil}
		}, http.StatusUnauthorized, []string{dpopInvalidToken}},
		"bound token as Bearer": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			return refusalSetup{newResource(t, w), bearerRequest(boundToken(t, w, ecKey(t))), nil}
		}, http.StatusUnauthorized, []string{dpopInvalidToken}},
		"invalid proof": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			key := ecKey(t)
			token := boundToken(t, w, key)
			return refusalSetup{newResource(t, w), dpopRequest(token, proofFor(t, key, token, resourceURI+"/other")), nil}
		}, http.StatusUnauthorized, []string{`DPoP error="invalid_dpop_proof", ` + algs + wantMetadata}},
		"bound token under DPoP without a proof": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			request := bearerRequest("")
			request.Header.Set("Authorization", "DPoP "+boundToken(t, w, ecKey(t)))
			return refusalSetup{newResource(t, w), request, nil}
		}, http.StatusUnauthorized, []string{`DPoP error="invalid_dpop_proof", ` + algs + wantMetadata}},
		"insufficient scope under Bearer": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
			return refusalSetup{newResource(t, w), bearerRequest(token), []isis.Requirement{isis.RequireScope("admin")}}
		}, http.StatusForbidden, []string{`Bearer error="insufficient_scope", scope="admin", ` + wantMetadata}},
		"insufficient scope under DPoP": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			key := ecKey(t)
			token := boundToken(t, w, key)
			return refusalSetup{newResource(t, w), dpopRequest(token, proofFor(t, key, token, proofTarget)), []isis.Requirement{isis.RequireScope("admin")}}
		}, http.StatusForbidden, []string{`DPoP error="insufficient_scope", scope="admin", ` + algs + wantMetadata}},
		"binding disagreement": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			key := ecKey(t)
			token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
			resource := introspectingResource(t, w, boundIntrospection(w, key, "DPoP", isistest.ProofThumbprint(t, key)))
			return refusalSetup{resource, bearerRequest(token), nil}
		}, http.StatusUnauthorized, []string{dpopInvalidToken}},
		"keys unavailable": {func(t *testing.T) refusalSetup {
			w := newWorld(t)
			token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
			resource := newResource(t, w)
			w.fake.Close()
			return refusalSetup{resource, bearerRequest(token), nil}
		}, http.StatusServiceUnavailable, nil},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			setup := entry.setup(t)
			called := false
			recorder := serve(setup.resource.Middleware(passthrough(&called), setup.requirements...), setup.request)
			if recorder.Code != entry.status || called || !slices.Equal(recorder.Header().Values("WWW-Authenticate"), entry.want) {
				t.Fatalf("status %d challenges %q", recorder.Code, recorder.Header().Values("WWW-Authenticate"))
			}
			direct := refuseDirectly(t, entry.setup(t))
			if direct.Code != entry.status || !slices.Equal(direct.Header().Values("WWW-Authenticate"), entry.want) {
				t.Fatalf("direct refusal: status %d challenges %q", direct.Code, direct.Header().Values("WWW-Authenticate"))
			}
		})
	}
}

// refuseDirectly answers setup's request without the middleware, as an application that calls Verify
// itself would: Refuse for a failed Verify, RefuseScope for the first requirement the caller misses.
func refuseDirectly(t *testing.T, setup refusalSetup) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	caller, err := setup.resource.Verify(setup.request)
	if err != nil {
		setup.resource.Refuse(recorder, setup.request, err)
		return recorder
	}
	for _, requirement := range setup.requirements {
		if !requirement.IsMetBy(caller) {
			setup.resource.RefuseScope(recorder, setup.request, requirement)
			return recorder
		}
	}
	t.Fatal("the request was admitted")
	return recorder
}

func TestResourceUsesTheConfiguredPublicURLBehindAProxy(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	public := "https://vault.example.net/api/things"
	proof := proofFor(t, key, token, public)
	if _, err := newResource(t, w).Verify(dpopRequest(token, proof)); !errors.Is(err, isis.ErrDPoPProof) {
		t.Fatalf("the default public URL must come from the resource URI, not the request host: %v", err)
	}
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: resourceURI, PublicURL: func(*http.Request) *url.URL {
		location, _ := url.Parse(public)
		return location
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resource.Verify(dpopRequest(token, proof)); err != nil {
		t.Fatalf("a proof for the configured public URL was refused: %v", err)
	}
}

func boundIntrospection(w world, key *ecdsa.PrivateKey, tokenType string, thumbprint string) func(string) map[string]any {
	return func(string) map[string]any {
		response := map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "client_id": "mobile", "scope": "read", "subject_type": "user", "token_type": tokenType}
		if thumbprint != "" {
			response["cnf"] = map[string]any{"jkt": thumbprint}
		}
		return response
	}
}

func TestIntrospectionDecidesTheBindingAndMustAgreeWithTheToken(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	bound := isistest.ProofThumbprint(t, key)
	cases := map[string]struct {
		introspected func(string) map[string]any
		accepted     bool
	}{
		"bound and declared DPoP":      {boundIntrospection(w, key, "DPoP", bound), true},
		"reported unbound":             {boundIntrospection(w, key, "Bearer", ""), false},
		"bound to another key":         {boundIntrospection(w, key, "DPoP", isistest.ProofThumbprint(t, ecKey(t))), false},
		"bound but declared a bearer":  {boundIntrospection(w, key, "Bearer", bound), false},
		"declared DPoP without a bind": {boundIntrospection(w, key, "DPoP", ""), false},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			resource := introspectingResource(t, w, entry.introspected)
			_, err := resource.Verify(dpopRequest(token, proofFor(t, key, token, proofTarget)))
			if entry.accepted != (err == nil) {
				t.Fatalf("accepted=%v, got %v", entry.accepted, err)
			}
		})
	}
}

func TestCallerCarriesAuthTimeAndACRFromTheTokenAndFromIntrospection(t *testing.T) {
	w := newWorld(t)
	authTime := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: userCaller(), AuthTime: authTime, ACR: "phr"})
	local, err := newResource(t, w).Verify(bearerRequest(token))
	if err != nil || !local.AuthTime.Equal(authTime) || local.ACR != "phr" {
		t.Fatalf("local caller %+v %v", local, err)
	}
	introspected, err := introspectingResource(t, w, func(string) map[string]any {
		return map[string]any{"active": true, "iss": w.fake.URL(), "aud": []string{resourceURI}, "sub": "user-1", "subject_type": "user", "auth_time": authTime.Unix(), "acr": "phr"}
	}).Verify(bearerRequest(token))
	if err != nil || !introspected.AuthTime.Equal(authTime) || introspected.ACR != "phr" {
		t.Fatalf("introspected caller %+v %v", introspected, err)
	}
	service, err := newResource(t, w).Verify(bearerRequest(w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: isis.Caller{Subject: "svc", Kind: isis.SubjectService, Service: &isis.Service{Slug: "svc"}}})))
	if err != nil || !service.AuthTime.IsZero() || service.ACR != "" {
		t.Fatalf("a service caller has no authentication event: %+v %v", service, err)
	}
}

func TestMiddlewareUnderStripPrefixChecksTheProofAgainstTheOriginalPath(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: "https://api.example.com/v1"})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	mux := http.NewServeMux()
	mux.Handle("/v1/", http.StripPrefix("/v1", resource.Middleware(passthrough(&called))))
	request := httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/things", nil)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set("DPoP", proofFor(t, key, token, "https://api.example.com/v1/things"))
	recorder := serve(mux, request)
	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf("status %d, called %v, challenges %q", recorder.Code, called, recorder.Header().Values("WWW-Authenticate"))
	}
}

func TestResourceAcceptsAProofWithAFractionalIssuedAt(t *testing.T) {
	w := newWorld(t)
	key := ecKey(t)
	token := boundToken(t, w, key)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := josejwt.Signed(signer).Claims(map[string]any{
		"jti": "fractional", "htm": http.MethodGet, "htu": proofTarget, "ath": isistest.AccessTokenHash(token), "iat": float64(time.Now().UnixMilli()) / 1000,
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newResource(t, w).Verify(dpopRequest(token, proof)); err != nil {
		t.Fatalf("a proof with a fractional iat was refused: %v", err)
	}
}

func TestCallerReadsFractionalExpiryAndAuthTimeFromIntrospection(t *testing.T) {
	w := newWorld(t)
	token := w.fake.AccessToken(isistest.AccessToken{Resource: resourceURI, Caller: oauthCaller()})
	issued := time.Now().Truncate(time.Second)
	resource := introspectingResource(t, w, func(string) map[string]any {
		response := boundIntrospection(w, nil, "Bearer", "")(token)
		response["exp"] = float64(issued.Add(time.Hour).UnixMilli()) / 1000
		response["auth_time"] = float64(issued.UnixMilli()+500) / 1000
		return response
	})
	caller, err := resource.Verify(bearerRequest(token))
	if err != nil || !caller.AuthTime.Equal(issued) || !caller.Expires.Equal(issued.Add(time.Hour)) {
		t.Fatalf("caller %+v, err %v", caller, err)
	}
}

type scriptedReplays struct {
	fresh   bool
	failure error
	keys    []string
	expires []time.Time
}

func (store *scriptedReplays) Remember(_ context.Context, key string, expires time.Time) (bool, error) {
	store.keys = append(store.keys, key)
	store.expires = append(store.expires, expires)
	return store.fresh, store.failure
}

func TestAFullReplayStoreRefusesNewProofsAndStillRefusesReplays(t *testing.T) {
	clock := newManualClock()
	w := newWorld(t, isis.WithClock(clock.Now), isis.WithReplayStore(isis.NewCappedReplayStore(1, clock.Now)))
	key := ecKey(t)
	token := boundToken(t, w, key)
	resource := newResource(t, w)
	signed := func() string {
		return isistest.SignDPoPProof(t, isistest.ProofSpec{Key: key, Method: http.MethodGet, URL: proofTarget, AccessToken: token, IssuedAt: clock.Now()})
	}
	first := signed()
	if _, err := resource.Verify(dpopRequest(token, first)); err != nil {
		t.Fatal(err)
	}
	called := false
	recorder := serve(resource.Middleware(passthrough(&called)), dpopRequest(token, signed()))
	if recorder.Code != http.StatusServiceUnavailable || called {
		t.Fatalf("a full store admitted a new proof: status %d", recorder.Code)
	}
	var failure *isis.DPoPProofError
	if _, err := resource.Verify(dpopRequest(token, first)); !errors.As(err, &failure) || failure.ProofReason != isis.ProofReplayed {
		t.Fatalf("expected the replay to be refused, got %v", err)
	}
	clock.Advance(3 * time.Minute)
	if _, err := resource.Verify(dpopRequest(token, signed())); err != nil {
		t.Fatalf("an expired entry still occupied the store: %v", err)
	}
}

func TestACustomReplayStoreDecidesProofUse(t *testing.T) {
	cases := map[string]struct {
		store     scriptedReplays
		status    int
		challenge string
	}{
		"accepts":     {scriptedReplays{fresh: true}, http.StatusNoContent, ""},
		"replayed":    {scriptedReplays{fresh: false}, http.StatusUnauthorized, `DPoP error="invalid_dpop_proof", algs="ES256 RS256 EdDSA", ` + wantMetadata},
		"unavailable": {scriptedReplays{fresh: true, failure: errors.New("store down")}, http.StatusServiceUnavailable, ""},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			store := entry.store
			w := newWorld(t, isis.WithReplayStore(&store))
			key := ecKey(t)
			token := boundToken(t, w, key)
			issued := time.Now().Truncate(time.Second)
			proof := isistest.SignDPoPProof(t, isistest.ProofSpec{Key: key, Method: http.MethodGet, URL: proofTarget, AccessToken: token, IssuedAt: issued})
			identity, err := isistest.ParseDPoPProof(proof)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			recorder := serve(newResource(t, w).Middleware(passthrough(&called)), dpopRequest(token, proof))
			if recorder.Code != entry.status || recorder.Header().Get("WWW-Authenticate") != entry.challenge {
				t.Fatalf("status %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
			}
			want := []string{isistest.ProofThumbprint(t, key) + "." + identity.ID}
			if !slices.Equal(store.keys, want) || !store.expires[0].Equal(issued.Add(2*time.Minute)) {
				t.Fatalf("store saw %q until %v", store.keys, store.expires)
			}
		})
	}
}
