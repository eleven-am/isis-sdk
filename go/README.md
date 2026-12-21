# isis-sdk for Go

    go get github.com/eleven-am/isis-sdk/go

Requires Go 1.26. Dependencies: `go-oidc/v3`, `go-jose/v4`, `x/oauth2`.

## Start

    issuer, err := isis.Discover(ctx, "https://isis.example.com",
        isis.WithHTTPClient(client), isis.WithLeeway(30*time.Second))

Create one `Issuer` per process. It fetches discovery once and shares one signing-key cache. The DPoP replay store is one per process. Defaults: 10 second HTTP timeout, 30 second leeway. `isis.WithClock` replaces the clock for tests.

`isis.NewIssuer(isis.IssuerMetadata{...}, opts...)` builds the same `Issuer` without any network call, from endpoints you already know. `Issuer`, `JWKSURI` and `TokenEndpoint` are required; `IntrospectionEndpoint`, `AuthorizationEndpoint`, `EndSessionEndpoint` and `IssuerParameter` are optional and the roles that need them refuse to start without them. `Discover` fetches the discovery document and then calls the same constructor.

The signing-key cache is measured with the real clock, not `isis.WithClock`, which only drives claim validation. It is refreshed when it is older than `isis.WithKeyMaxAge` (default 5 minutes) and, on an unknown `kid` or a signature that does not verify, refetched at most once per `isis.WithKeyRefetchInterval` (default 30 seconds). `Discover` and `NewIssuer` refuse a max age shorter than the refetch interval. A successful fetch replaces the key set, so a key that isis removed stops verifying as soon as isis is reachable.

If isis cannot be reached or answers with an error, the SDK keeps verifying with the last key set it fetched successfully and tries again after each interval, but only until `isis.WithKeyExpiry` (default 10 minutes, measured from the last successful fetch) has passed. After that every verification returns `ErrKeysUnavailable` (503 from `Middleware`) until a fetch succeeds, so a blocked JWKS fetch can keep a key that isis removed in an emergency working for at most the expiry. `ErrKeysUnavailable` is also returned when no key set has ever been fetched, or when a token needs a key the held set does not contain and the key set cannot be refetched. The expiry must not be shorter than the max age: if you raise `WithKeyMaxAge` above 10 minutes, raise `WithKeyExpiry` with it.

After any fetch, including the first, there is a refetch window (30 seconds by default) in which a key that was published and used in the same instant is refused. Scheduled isis rotation publishes keys 24 hours ahead, so only an emergency rotation is affected.

## The caller

Every role yields an `isis.Caller`:

    type Caller struct {
        Subject    string
        Kind       SubjectKind   // SubjectUser | SubjectService
        Credential Credential    // CredentialSession | CredentialUserKey | CredentialOAuth
        ClientID   string
        Scopes     []string      // resource scopes from Gate and Resource; empty after sign-in
        Groups     []string
        Person     *Person       // users: email, name, picture
        Service    *Service      // services: name, slug, owner
        Actor      string        // delegation (act.sub)
        TokenID    string
        Expires    time.Time
        AuthTime   time.Time     // when the user signed in; zero when absent
        ACR        string        // authentication context the sign-in satisfied
    }

`AuthTime` and `ACR` come from the access token or the introspection response of a person calling a `Resource`. They are empty for services and for callers verified by `Gate`.

Handlers read it with `isis.CallerFrom(r.Context())`.

## Role 2: an app behind the gate

`examples/gate`. isis signs an identity assertion into `X-Isis-Assertion`. The gate verifies it and nothing else: plain `x-isis-*` headers are never read, so a request that bypasses the proxy is refused with 401.

    gate := issuer.Gate("https://app.example.com")
    http.ListenAndServe(":8080", gate.Middleware(mux))

`gate.Verify(r)` returns the `Caller` without middleware. The public origin must equal the application's registered public origin.

### Migrating from plain x-isis-* headers

Replace code that reads `X-Isis-User-Id`, `X-Isis-Scopes` and similar headers with `isis.CallerFrom(ctx)`. The mapping is: user id and service id become `Subject`; `X-Isis-Subject-Type` becomes `Kind`; `X-Isis-Scopes` becomes `Scopes`; `X-Isis-Groups` becomes `Groups`; user email and names become `Person`; service name, slug and owner become `Service`. isis still sends the plain headers next to the assertion for now; do not trust them, because only the assertion is signed.

## Role 1: an application that signs users in

`examples/app`.

    app, err := issuer.App(isis.AppConfig{
        ClientID: "web", Auth: isis.ClientSecret(secret),
        RedirectURL: "https://app.example.com/callback",
        Scopes: []string{"profile", "email", "offline_access"},
        StateKey: key,
    })

`StateKey` is 32 random bytes (for example `openssl rand -base64 32`, decoded); the all-zero key is refused.

- `app.SignIn(w, r, isis.SignIn{ReturnTo: "/"})` redirects to isis with state, nonce and an S256 PKCE challenge held in an encrypted `__Host-` cookie. `ReturnTo` must be a local path: it starts with a single `/` and has no backslash or control character. `Prompt`, `MaxAge` (zero means unset; use `Prompt: "login"` to force a fresh sign-in) and `ACRValues` request re-authentication or a passkey.
- `app.Complete(w, r)` checks state, the RFC 9207 `iss` parameter, exchanges the code, verifies the ID token and nonce, and returns `SignedIn{Caller, Tokens, IDToken, Scopes, SessionID, ReturnTo}`. `Scopes` holds the OIDC scopes granted at sign-in; `Caller.Scopes` stays empty because it carries resource scopes only.
- `app.Refresh(ctx, refreshToken)` returns the rotated tokens. Store the new refresh token; the old one is dead.
- `app.SignOutURL(idToken, postLogoutURI, state)` builds the RP-initiated logout redirect.
- `app.BackChannelLogout(fn)` is an `http.Handler` for the registered back-channel logout URI. It accepts only `logout+jwt` tokens with the logout event, a `sub` or `sid`, and no `nonce`, then calls `fn` with a `LogoutNotice`. `fn` must be idempotent; the SDK keeps no replay cache.

`isis.PrivateKey(signer, kid)` replaces `ClientSecret` for `private_key_jwt` (RS256 or P-256 ES256 keys). Every request carries a fresh assertion.

Only one sign-in can be in flight per browser: a second `SignIn` replaces the first one's cookie.

## Role 3: calling a protected resource

`examples/caller`.

    service, err := issuer.Service(isis.ServiceConfig{ClientID: id, Auth: isis.ClientSecret(secret)})
    client := service.Client(ctx, "https://api.example.com/v1", "read")
    reply, err := client.Get("https://api.example.com/v1/things")

- `service.TokenSource(ctx, resourceURI, scopes...)` is an `oauth2.TokenSource` using client credentials with the RFC 8707 `resource` parameter. It renews 60 seconds before expiry and fetches once under concurrency.
- `service.Client(...)` adds `Authorization` to every request. With `ServiceConfig.DPoPKey` set (ES256, RS256 or Ed25519), tokens are DPoP-bound and each request carries a fresh proof with `ath`; a `use_dpop_nonce` challenge is retried once if the body can be replayed.
- Redirects are not followed: the `3xx` response is returned to the caller, so credentials never go to another host.
- The `ctx` passed to `TokenSource` or `Client` must outlive the source or client: it is used for every token request the source makes later.
- `service.Exchange(ctx, subjectToken, targetURI, scopes...)` performs RFC 8693 token exchange.

A resource may answer 401 or 403 with `insufficient_user_authentication`. `isis.ParseChallenge(resp.Header)` returns an `*OAuthError` carrying `MaxAge` and `ACRValues` so the caller can send the user through step-up.

## Role 3: receiving calls

`examples/resource`.

    resource, err := issuer.Resource(isis.ResourceConfig{URI: "https://api.example.com/v1"})
    mux.Handle("/things", resource.Middleware(handler, isis.RequireScope("read")))

The resource URI is canonicalised like isis does: scheme and host lower-cased, the default port dropped, the path kept as written (a trailing slash is significant). `Gate` canonicalises its public origin the same way and ignores a trailing slash.

- No credential: 401 with two challenges, `Bearer resource_metadata="..."` (RFC 9728) and `DPoP algs="ES256 RS256 EdDSA", resource_metadata="..."`.
- Invalid token: 401 `invalid_token` under the scheme the caller used. Missing scope: 403 `insufficient_scope`.
- Signing keys or introspection unavailable: 503, no challenge.
- With `Introspection: &isis.Introspection{ClientID, Auth}` every request is introspected (no cache) and the introspection response is authoritative for scopes, groups and the key binding.

### DPoP-bound tokens

A token bound to a key (`cnf.jkt`) must arrive as `Authorization: DPoP <token>` with exactly one `DPoP` proof header (RFC 9449). The proof must be a `dpop+jwt` signed with ES256, RS256 (key of 2048 bits or more) or EdDSA, carry its public key, and match the request method, the public URL (query and fragment ignored), the token (`ath`) and the token's `cnf.jkt`; its `iat` must be within 60 seconds of now. A proof header value over 8192 bytes, or a proof header or claims JSON nested deeper than 16 levels, with duplicate members, a lone surrogate, invalid UTF-8 or a number that overflows, is malformed. A proof is accepted once: the replay store lives in memory, one per process, shared by every `Issuer`, holds at most 65536 proofs and evicts expired then oldest proofs. Run one process per resource or keep proofs sticky if you scale out, because replay state is not shared. Server-issued DPoP nonces are not required.

- A bound token sent as `Bearer` is refused with `ErrSenderConstrained` (401 `DPoP invalid_token`). The `DPoP` scheme with a token that is not bound is `invalid_token`.
- A bad, missing or replayed proof is `ErrDPoPProof` (401 `DPoP invalid_dpop_proof`); both errors wrap `ErrInvalidToken`.
- With introspection, the token's binding and the introspection result (`cnf.jkt` and `token_type` of `DPoP`) must agree, otherwise the request is refused.

The proof is checked against the public URL, which defaults to the scheme and host of the resource URI plus the request's escaped path; `Host` and `X-Forwarded-*` are never read. Behind a proxy that rewrites the path, set `ResourceConfig.PublicURL` to a function returning the URL the client called.

## Errors

`ErrNoCredential`; `ErrInvalidToken` wrapped by `ErrMalformed`, `ErrWrongType`, `ErrExpired`, `ErrNotYetValid`, `ErrAudience`, `ErrSignature`, `ErrSenderConstrained`, `ErrDPoPProof`; `ErrIssuerMismatch`; `ErrStateMismatch`; `ErrNonceMismatch`; `ErrKeysUnavailable`; `ErrIntrospectionUnavailable`; `ErrInvalidReturnTo`; `*OAuthError{Code, Description, Status, MaxAge, ACRValues}`.

## Testing your app

`isistest` is an in-process fake issuer with discovery, JWKS, token and introspection endpoints:

    fake := isistest.NewServer(t)
    issuer, _ := isis.Discover(ctx, fake.URL(), isis.WithHTTPClient(fake.HTTPClient()))
    assertion := fake.AssertionFor("https://app.example.com", isis.Caller{Subject: "u1", Kind: isis.SubjectUser})

`fake.AccessToken`, `fake.LogoutToken`, `fake.RegisterClient`, `fake.Authorize` and `fake.RotateKey` cover the other roles.
