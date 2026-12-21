# isis-sdk for Go

    go get github.com/eleven-am/isis-sdk/go

Requires Go 1.26. Dependencies: `go-oidc/v3`, `go-jose/v4`, `x/oauth2`.

## Start

    issuer, err := isis.Discover(ctx, "https://isis.example.com",
        isis.WithHTTPClient(client), isis.WithLeeway(30*time.Second))

Create one `Issuer` per process. It fetches discovery once and shares one signing-key cache. Defaults: 10 second HTTP timeout, 30 second leeway. `isis.WithClock` replaces the clock for tests.

The signing-key cache is measured with the real clock, not `isis.WithClock`, which only drives claim validation. It is refreshed when it is older than `isis.WithKeyMaxAge` (default 5 minutes) and, on an unknown `kid` or a signature that does not verify, refetched at most once per `isis.WithKeyRefetchInterval` (default 30 seconds). `Discover` refuses a max age shorter than the refetch interval. A successful fetch replaces the key set, so a key that isis removed stops verifying as soon as isis is reachable. Because the last keys are kept during an outage, anyone able to block the app's JWKS fetches keeps a key isis removed in an emergency working for as long as the block lasts.

If isis cannot be reached or answers with an error, the SDK keeps verifying with the last key set it fetched successfully and tries again after each interval. `ErrKeysUnavailable` is returned only when no key set has ever been fetched, or when a token needs a key the held set does not contain and the key set cannot be refetched.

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
    }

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

The resource URI is canonicalised like isis does: scheme and host lower-cased, the default port dropped, the path kept as written (a trailing slash is significant). `Gate` canonicalises its public origin the same way and ignores a trailing slash.
    mux.Handle("/things", resource.Middleware(handler, isis.RequireScope("read")))

- No token: 401 `Bearer resource_metadata="..."` (RFC 9728).
- Invalid token: 401 `invalid_token`. Missing scope: 403 `insufficient_scope`.
- Signing keys or introspection unavailable: 503.
- With `Introspection: &isis.Introspection{ClientID, Auth}` every request is introspected (no cache) and the introspection response is authoritative for scopes and groups.
- Sender-constrained (DPoP) tokens are refused: this SDK does not check proofs on the receiving side yet.

## Errors

`ErrNoCredential`; `ErrInvalidToken` wrapped by `ErrMalformed`, `ErrWrongType`, `ErrExpired`, `ErrNotYetValid`, `ErrAudience`, `ErrSignature`, `ErrSenderConstrained`; `ErrIssuerMismatch`; `ErrStateMismatch`; `ErrNonceMismatch`; `ErrKeysUnavailable`; `ErrIntrospectionUnavailable`; `ErrInvalidReturnTo`; `*OAuthError{Code, Description, Status, MaxAge, ACRValues}`.

## Testing your app

`isistest` is an in-process fake issuer with discovery, JWKS, token and introspection endpoints:

    fake := isistest.NewServer(t)
    issuer, _ := isis.Discover(ctx, fake.URL(), isis.WithHTTPClient(fake.HTTPClient()))
    assertion := fake.AssertionFor("https://app.example.com", isis.Caller{Subject: "u1", Kind: isis.SubjectUser})

`fake.AccessToken`, `fake.LogoutToken`, `fake.RegisterClient`, `fake.Authorize` and `fake.RotateKey` cover the other roles.
