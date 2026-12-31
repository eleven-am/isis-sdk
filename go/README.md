# isis-sdk for Go

    go get github.com/eleven-am/isis-sdk/go

Requires Go 1.26. Dependencies: `go-oidc/v3`, `go-jose/v4`, `x/oauth2`.

## Start

    issuer, err := isis.Discover(ctx, "https://isis.example.com",
        isis.WithHTTPClient(client), isis.WithLeeway(30*time.Second))

Create one `Issuer` per process. It fetches discovery once and shares one signing-key cache. The DPoP replay store is one per process. Defaults: 10 second HTTP timeout, 30 second leeway. `isis.WithClock` replaces the clock for tests.

`isis.NewIssuer(isis.IssuerMetadata{...}, opts...)` builds the same `Issuer` without any network call, from endpoints you already know. `Issuer` and `JWKSURI` are required; `TokenEndpoint`, `IntrospectionEndpoint`, `AuthorizationEndpoint`, `EndSessionEndpoint`, `UserInfoEndpoint`, `IssuerParameter`, `SigningAlgorithms`, `TokenEndpointAuthMethods` and `IntrospectionEndpointAuthMethods` are optional, and the roles that need them (`App` and `Service` need the token endpoint, `Resource` introspection needs the introspection endpoint) refuse to start without them. `Discover` fetches the discovery document and then calls the same constructor. Without `SigningAlgorithms`, and without `Algorithms` in the profile, `NewIssuer` accepts `RS256` only.

The issuer is compared exactly, byte for byte, including a trailing slash: give `Discover` the issuer string the provider publishes. Authentik, for example, publishes `https://authentik.example.com/application/o/app/` with the slash, and leaving it off fails with `ErrIssuerMismatch`. A discovery document that names any other issuer is refused.

`issuer.Ready(ctx)` loads the signing keys, so a readiness probe can report the issuer as usable before the first request. Requests to the issuer never follow redirects.

When an issuer has no `/.well-known/openid-configuration` (404) and the profile is `Standard`, `Discover` reads the RFC 8414 document at `/.well-known/oauth-authorization-server` instead. Such an issuer serves `Resource` and `Service`; `App` refuses it, because sign-in needs OpenID Connect.

Every endpoint you provide, and the issuer itself, must use `https://`: `Discover` and `NewIssuer` refuse an `http://` address unless `isis.WithAllowInsecureRequests()` is passed. Under a `Standard` profile an issuer that is not a URL (for example Pomerium's bare route host) is accepted; every endpoint still has to be https.

## Profiles

An `Issuer` verifies tokens under one profile. `isis.ProfileIsis()` is the default and needs no configuration. `isis.Standard` builds a profile for any other OIDC or OAuth provider; pass it with `isis.WithProfile`.

    profile, err := isis.Standard(isis.StandardProfile{
        AccessTokenTypes: []string{"at+jwt"},
    })
    issuer, err := isis.Discover(ctx, "https://idp.example.com", isis.WithProfile(profile))

| Field              | Default                   | Meaning                                                                                                                                                         |
| ------------------ | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Algorithms`       | what discovery advertises | Signing algorithms accepted. When set, it wins over discovery. Only RS, PS and ES (256, 384, 512) and `EdDSA` are allowed; `none` and `HS*` are never accepted. |
| `AccessTokenTypes` | `["at+jwt"]`              | The accepted access token `typ` values: media types such as `at+jwt`, or `JWT`. An empty list or a blank value is a configuration error.                       |
| `AssertionType`    | empty                     | The `typ` of the gate assertion. Set together with `AssertionHeader`, or not at all.                                                                            |
| `AssertionHeader`  | empty                     | The request header that carries the assertion. Needed by `Gate`; without it `Gate` returns an error.                                                            |
| `GroupsClaim`      | `["groups"]`              | Where the groups are, as a list of object member names: `[]string{"realm_access", "roles"}` reads `realm_access.roles`.                                         |
| `ClientAssertionAudience` | `AssertionAudienceIssuer` | The `aud` of a `private_key_jwt` client assertion: the issuer, or `AssertionAudienceEndpoint` for the URL of the endpoint being called.        |

What each setting means:

- `ProfileIsis()` accepts `RS256` only, `typ` `at+jwt` for access tokens and `isis-assertion+jwt` for assertions, the header `X-Isis-Assertion`, and the isis claims (`subject_type` and `credential`, and `sid` at sign-in) exactly as before.
- Signing algorithms come from `Algorithms` when you set it. Otherwise they are the accepted algorithms that discovery advertises (`id_token_signing_alg_values_supported`), or `RS256` when it advertises none. An issuer that advertises only algorithms the SDK refuses is a construction error.
- Client authentication is `client_secret_basic`, or `client_secret_post` when `token_endpoint_auth_methods_supported` offers post and not basic. Introspection uses `introspection_endpoint_auth_methods_supported`, or the token endpoint list when it is absent. `ProfileIsis()` always uses basic.
- A person with no `name` claim takes `preferred_username` as the display name.
- `AccessTokenTypes` entries are compared as media types (RFC 7515 section 4.1.9): case-insensitive, and `at+jwt` equals `application/at+jwt`, in the configured value as well as in the token. The generic type `JWT` (or `application/jwt`) matches an absent `typ`, `JWT` or `application/jwt`; a `typ` that is present but not a string, or a media type not in the list, is refused. `ProfileIsis()` compares `typ` exactly.
- The audience rule: every token must carry the expected audience, as a string or as a member of a list. A resource expects `ResourceConfig.Audience`; an empty value means unset and the resource URI is used. `Gate` returns an error for an empty audience; a `Standard` gate compares the audience literally, with no canonicalisation. An `isis` gate canonicalises its public origin.
- An ID token is never an access token. Two defences apply, and the second is not complete. First, the resource audience must be an API identifier that never equals any client id (an ID token's audience is the client id). Second, when every configured access token type is `at+jwt`, the SDK refuses an access token that carries `nonce`, `at_hash` or `c_hash`, the claims OpenID Connect Core defines for ID tokens only, as malformed. If you accept `JWT` or another type, or a provider issues ID tokens with none of these claims, audience separation is the only protection.
- `Kind` under `Standard`: a token whose `sub` equals its `client_id` is a service; anything else is a user. Keycloak service accounts have a `sub` that is the service account user, not the client, so they read as users there. Entra app-only tokens also read as users. Read the raw claims (`Caller.Claims`) if you need another signal such as `idtyp` or `azp`.
- `Credential` is fixed by the surface: `session` for `App` and `Gate`, `oauth` for `Resource`. The isis-only claims (`credential`, `subject_type`, `service_name`, `service_slug`, `owner_id`) are ignored, and a service has a non-nil, empty `Service`.
- Scopes come from `scope`, as a space-separated string or a list; if it is absent or empty, from `scp` as a list or a space-separated string. The members of a list are kept verbatim, with no splitting; a member that is not a string (or is `null`) is malformed.
- The groups path is a list of names. A missing claim gives an empty list; a single string is a one-item list; a value that is not an object partway along the path, or a final value that is neither a string nor a list of strings, is malformed. Delimited strings are not split. `ProfileIsis()` accepts only a list.
- `SessionID` after sign-in is required under `isis` and empty when the provider sends no `sid` under `Standard`.
- With `Resource` introspection configured, a token that is not a compact JWS is verified only by introspection; a compact JWS is exactly three non-empty base64url segments, and without introspection anything else is malformed. The response must be active and carry the expected audience. Its `iss` is required and must match under `ProfileIsis()`, and optional but must match when present under `Standard`. A DPoP binding is checked against the introspected `cnf.jkt`.
- `email_verified` may be a boolean, `"true"` or `"false"`; anything else is malformed.
- A token whose `cnf` claim has no `jkt` is malformed on every surface.
- A token without `kid` verifies only when the key set holds exactly one key; with several keys `kid` is required and a token without it fails as `ErrSignature`.
- A provider with no `end_session_endpoint` makes `SignOutURL` return `ErrNoEndSession`.
- Back-channel logout works under every profile. `ProfileIsis()` requires `typ` `logout+jwt`; `Standard` also accepts `JWT`, `application/jwt` or no `typ` (OpenID Connect Back-Channel Logout 1.0 does not make `typ` a validation step).

### Provider examples

Check these against your deployment: provider settings differ between versions and configurations.

Client assertions and token requests differ between providers (from provider documentation, not tested against live deployments here):

- Okta and Authentik document the endpoint URL as the `private_key_jwt` audience: set `ClientAssertionAudience: isis.AssertionAudienceEndpoint`.
- Entra ID takes no RFC 8707 `resource`: set `ServiceConfig.OmitResource` and ask for the scope `<app-id-uri>/.default`.
- Auth0 selects the API with `audience`: set `ServiceConfig.TokenParameters: map[string]string{"audience": api}` for client credentials and `SignIn.Parameters: map[string]string{"audience": api}` for sign-in.

Keycloak (access tokens use `typ` `JWT`; groups live in a role claim, not `groups`):

    profile, err := isis.Standard(isis.StandardProfile{
        AccessTokenTypes: []string{"JWT"},
        GroupsClaim:      []string{"realm_access", "roles"},
    })
    issuer, err := isis.Discover(ctx, "https://keycloak.example.com/realms/main", isis.WithProfile(profile))

Authentik (the `groups` claim comes from its scope mapping; confirm the access token `typ`; keep the trailing slash of the issuer):

    profile, err := isis.Standard(isis.StandardProfile{AccessTokenTypes: []string{"at+jwt", "JWT"}})
    issuer, err := isis.Discover(ctx, "https://authentik.example.com/application/o/app/", isis.WithProfile(profile))

Google (sign-in with `App`; Google's access tokens are opaque, so do not use it as a `Resource` issuer):

    profile, err := isis.Standard(isis.StandardProfile{AccessTokenTypes: []string{"JWT"}})
    issuer, err := isis.Discover(ctx, "https://accounts.google.com", isis.WithProfile(profile))

Pomerium (`examples/pomerium`): the assertion is ES256, in `X-Pomerium-Jwt-Assertion`, its audience is the route host, and its issuer is the bare route host.

    profile, err := isis.Standard(isis.StandardProfile{
        Algorithms:       []string{"ES256"},
        AccessTokenTypes: []string{"JWT"},
        AssertionType:    "JWT",
        AssertionHeader:  "X-Pomerium-Jwt-Assertion",
    })
    issuer, err := isis.NewIssuer(isis.IssuerMetadata{
        Issuer:  routeHost,
        JWKSURI: "https://" + routeHost + "/.well-known/pomerium/jwks.json",
    }, isis.WithProfile(profile))
    gate, err := issuer.Gate(routeHost)

Cloudflare Access (the assertion is RS256 in `Cf-Access-Jwt-Assertion`; the audience is the application's AUD tag, which Access may send as a list; keys at `/cdn-cgi/access/certs`):

    profile, err := isis.Standard(isis.StandardProfile{
        Algorithms:       []string{"RS256"},
        AccessTokenTypes: []string{"JWT"},
        AssertionType:    "JWT",
        AssertionHeader:  "Cf-Access-Jwt-Assertion",
    })
    issuer, err := isis.NewIssuer(isis.IssuerMetadata{
        Issuer:  "https://" + team + ".cloudflareaccess.com",
        JWKSURI: "https://" + team + ".cloudflareaccess.com/cdn-cgi/access/certs",
    }, isis.WithProfile(profile))
    gate, err := issuer.Gate(audTag)

For Cloudflare the `iat` is the start of the session, so a long session still verifies as long as `exp` has not passed. The Authentik and Google details above and the exact Keycloak claim layout are unverified against live deployments here.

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
        GroupsStated bool        // the token carries a groups claim, even an empty one
        Person     *Person       // users: email, name, picture
        Service    *Service      // services: name, slug, owner
        Actor      string        // delegation (act.sub)
        TokenID    string
        Expires    time.Time
        CredentialExpires time.Time // gate only: the latest moment to trust the credential without asking isis; zero means unknown
        AuthTime   time.Time     // when the user signed in; zero when absent
        ACR        string        // authentication context the sign-in satisfied
        AMR        []string      // RFC 8176 method references of the sign-in; nil when the token has none
    }

`Groups` is always a list, empty when the token carries none. `GroupsStated` tells the two cases apart: it is true when the claim at the groups path is present and not `null`, including `[]`. To read a claim the SDK does not expose, decode the verified claims:

    var claims struct {
        Department string `json:"department"`
    }
    if err := caller.Claims(&claims); err != nil { return err }

`Claims` returns an error on a `Caller` you built yourself.

`AuthTime` and `ACR` come from the token or introspection response that was verified. They are zero when the token carries no `auth_time` or `acr`. `AMR` is the `amr` claim of the verified token (isis puts it only in ID tokens), nil when absent (access tokens and gate assertions carry none) and `ErrMalformed` when it is not a list of strings. isis emits only RFC 8176 values: `isis.AMRPassword` (`pwd`), `isis.AMROneTimePassword` (`otp`), `isis.AMRProofOfPossession` (`pop`) and `isis.AMRMultiFactor` (`mfa`). Decide on `ACR`, treat `AMR` as informative and ignore values you do not know.

`caller.HasGroup(name)` reports group membership. `CredentialExpires` comes from the gate assertion's `credential_exp` claim and is zero when an older isis does not send it (isis sends it only in gate assertions; a standard profile never sets it): zero means unknown, never "does not expire". Bound live sockets by it, not by a guessed lifetime. Access tokens do not carry it; `Expires` already is their deadline.

Handlers read it with `isis.CallerFrom(r.Context())`.

## Role 2: an app behind the gate

`examples/gate`. isis signs an identity assertion into `X-Isis-Assertion`. The gate verifies it and nothing else: plain `x-isis-*` headers are never read, so a request that bypasses the proxy is refused with 401.

    gate, err := issuer.Gate("https://app.example.com")
    if err != nil { log.Fatal(err) }
    http.ListenAndServe(":8080", gate.Middleware(mux))

`issuer.Gate` returns an error when the profile has no assertion settings or the audience is empty. `gate.Verify(r)` returns the `Caller` without middleware. The public origin must equal the application's registered public origin. Under `Standard` the header is the profile's `AssertionHeader` and the audience is compared as written.

**Use isis v0.0.28 or newer before upgrading this SDK.** For the isis profile, `gate.Verify(request)` requires a full request and a signed assertion with a nonempty `jti`, the exact request method in `htm` and the normalized public URL in `htu`. Verification ignores the query and fragment. A missing claim, mismatch or duplicate ID is refused. Verify once per request and pass the resulting caller downstream. A proxy retry needs a fresh assertion. A Standard profile can reuse an assertion for an entire session. It skips binding and replay checks and ignores the public path prefix. Issuer clock leeway defaults to 30 seconds. Configuration outside 0–30 seconds is rejected.

If a trusted proxy strips `/apps/books` and forwards `/library`, restore the public path with this fixed prefix.

    gate, err := issuer.Gate("https://app.example.com", isis.WithPublicPathPrefix("/apps/books"))

Go reads the path from `RequestURI`, falling back to `URL.EscapedPath()` when it is empty. The standard `http.StripPrefix` handler leaves `RequestURI` intact, so omit the mount prefix in that case.

With a prefix configured, the incoming path must start with a slash and contain no literal or percent-encoded dot segments. The root `/` maps to the prefix itself, so `/apps/books` and `/apps/books/` remain distinct. Preserve the original public path if both routes are needed. The configured prefix begins with a slash and contains nonempty ASCII segments using letters, digits, hyphens, periods, underscores or tildes. Dot segments and a trailing slash are invalid. The prefix never changes the configured origin. Forwarded headers do not supply it. The default test assertion helper signs `GET /`. Use `AssertionBoundTo` to sign another method or the full public URL.

**Replay capacity.** By default, every issuer and gate in the process shares one 65,536-entry replay store with DPoP. Each issuer and ID pair is retained through expiry plus leeway. With a 60-second lifetime and the default 30-second leeway, about 730 new gate requests per second sustained for 90 seconds can fill an otherwise empty store. DPoP traffic reduces that headroom. New requests requiring a record fail closed with HTTP 503 at capacity or on storage failure. For replicas configure `WithReplayStore` with one shared implementation that atomically checks and records each ID. Size it for peak combined traffic and the applicable retention windows.

### Gate options

Both checks are off unless you pass them, so existing callers are unchanged. Turn them on:

    gate, err := issuer.Gate("https://app.example.com",
        isis.WithTrustedProxies(netip.MustParsePrefix("10.0.0.0/8")),
        isis.WithSessionOrigins("https://app.example.com"),
    )

- `WithTrustedProxies(prefixes...)` accepts a request only when its peer address (`RemoteAddr`) is inside a listed prefix; any other request fails with `ErrUntrustedSource` (403 from `Middleware`). Behind a load balancer the peer is the balancer, so list it too. An empty list, an invalid prefix, or an IPv4-mapped IPv6 prefix is a configuration error: list IPv4 prefixes as IPv4. A peer that is IPv4-mapped or carries an IPv6 zone is compared without the mapping or zone.
- `WithSessionOrigins(origins...)` refuses a request whose credential is a session when it carries an `Origin` header that is not one of `origins`, with `ErrCrossOrigin` (403). Each origin must be an absolute `http` or `https` origin without path, query or fragment (one trailing slash is allowed), or the literal `null`; anything else is a configuration error. Origins are compared after `isis.CanonicalOrigin`, which returns `scheme://host[:port]` lower-cased with the default port dropped, for your own comparisons. Bearer-token and key callers are not checked, because the gate reads those only from `Authorization`.

### Anonymous access

For a resource that isis serves to anyone (an anonymous-access resource), the gate sends no assertion to a visitor who is not signed in. `gate.OptionalMiddleware(next)` serves both: a signed-in request reaches `next` with the caller in the context (`isis.CallerFrom`), an anonymous one reaches it with none. `gate.VerifyOptional(r)` returns `(Caller, bool, error)` for the same decision without middleware.

- An absent or empty assertion is anonymous. A present assertion is verified exactly as `Verify` does, so an invalid, expired, replayed or mis-bound one is refused (401) and never downgraded to anonymous.
- A request with no assertion but a non-empty identity header (the closed list in `spec/vectors/v1/anonymous.json`; the `x-isis-vary` hint is not one) is refused with `ErrMalformed`, because the gate would have sent the assertion with them. `WithTrustedProxies` is checked first.
- Every response, refusals included, carries `Vary: Cookie, Authorization`, merged at write time with any `Vary` your handler sets.
- The application still owes the rest: mark responses that differ by caller `Cache-Control: private`, and refuse anonymous writes yourself.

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

- `app.SignIn(w, r, isis.SignIn{ReturnTo: "/"})` redirects to isis with state, nonce and an S256 PKCE challenge held in an encrypted `__Host-` cookie. `ReturnTo` must be empty or a local path of at most 2048 bytes: it starts with a single `/` and has no backslash or control character. `Prompt`, `MaxAge` (zero means unset; a positive value below one second is sent as `max_age=1`; use `Prompt: "login"` to force a fresh sign-in) and `ACRValues` (at most 256 bytes joined with spaces, otherwise `ErrInvalidACRValues`) request re-authentication or a passkey. `Parameters` adds other authorization parameters, such as `login_hint`, `audience` or `resource`; an empty name or one the SDK sets (`response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`, `acr_values`, `request`, `request_uri`, `response_mode`) fails with `ErrReservedParameter` before any cookie is set. A query already on the authorization or end-session endpoint is kept (RFC 6749 section 3.1). `Complete` enforces them: with `MaxAge` set, an ID token without `auth_time` is refused and an older authentication fails with `ErrStaleAuthentication`; with `ACRValues` set, a missing or different `acr` fails with `ErrUnmetACR`.
- `app.Complete(w, r)` checks state, the RFC 9207 `iss` parameter, exchanges the code, verifies the ID token and nonce, and returns `SignedIn{Caller, Tokens, IDToken, Scopes, SessionID, ReturnTo}`. The ID token needs `iat`, may not be issued in the future (beyond the leeway), needs `azp` when it has several audiences, and any `azp` must equal the client id (`null` counts as absent). It needs a non-empty `sub`, and an `at_hash`, when present, must match the access token; failures are the typed errors such as `ErrMalformed` and `ErrAudience`. Under `ProfileIsis` an ID token without `sid` is refused; under `Standard` `SessionID` is empty when the provider sends none. `Scopes` holds the OIDC scopes granted at sign-in; `Caller.Scopes` stays empty because it carries resource scopes only.
- `app.Refresh(ctx, refreshToken, expectedSubject)` returns the rotated tokens; pass `signedIn.Caller.Subject`. Store the new refresh token; the old one is dead. A refreshed ID token is verified like the sign-in one (without the nonce, `MaxAge` and `ACRValues` checks) and is not returned; a `sub` other than `expectedSubject` fails with `ErrSubjectMismatch` and an empty `expectedSubject` is an error (OpenID Connect Core section 12.2). Its `auth_time` is not compared with the sign-in's, because isis renews it after a step-up in the same session, and its `nonce` is not compared, because the original is not kept. Migrating from 0.4: `app.Refresh(ctx, refreshToken, signedIn.Caller.Subject)`.
- `app.UserInfo(ctx, accessToken, expectedSubject)` reads the UserInfo endpoint (OpenID Connect Core 5.3) and returns `UserInfo{Subject, Person, Groups, GroupsStated}`, with `info.Claims(&into)` for the rest. `expectedSubject` is the `Caller.Subject` from sign-in; another `sub` fails with `ErrSubjectMismatch`. An issuer without `userinfo_endpoint` gives `ErrNoUserInfo`; a refusal is an `*OAuthError`; only JSON responses are accepted, not signed or encrypted ones. Nothing calls it automatically.
- `app.SignOutURL(idToken, postLogoutURI, state)` builds the RP-initiated logout redirect, or returns `ErrNoEndSession` when the issuer advertises no `end_session_endpoint`.
- `app.BackChannelLogout(fn)` is an `http.Handler` for the registered back-channel logout URI. It accepts only logout tokens of an accepted `typ` (see Profiles) with the logout event, a `sub` or `sid`, and no `nonce`, then calls `fn` with a `LogoutNotice`. `fn` must be idempotent; the SDK keeps no replay cache.

`isis.PrivateKey(signer, kid)` replaces `ClientSecret` for `private_key_jwt` (RS256 or P-256 ES256 keys). Every request carries a fresh assertion, whose audience is the issuer unless the profile says otherwise (`ClientAssertionAudience`). An application with no secret uses `Auth: isis.PublicClient()`, which signs in with PKCE only (`token_endpoint_auth_method=none`). `Service` and `Resource` introspection refuse a public client.

Only one sign-in can be in flight per browser: a second `SignIn` replaces the first one's cookie.

## Role 3: calling a protected resource

`examples/caller`.

    service, err := issuer.Service(isis.ServiceConfig{ClientID: id, Auth: isis.ClientSecret(secret)})
    client := service.Client(ctx, "https://api.example.com/v1", "read")
    reply, err := client.Get("https://api.example.com/v1/things")

- `service.TokenSource(ctx, resourceURI, scopes...)` is an `oauth2.TokenSource` using client credentials with the RFC 8707 `resource` parameter (not sent when the URI is empty). It renews 60 seconds before expiry and fetches once under concurrency.
- `service.Client(...)` adds `Authorization` to every request. With `ServiceConfig.DPoPKey` set (ES256, RS256 or Ed25519), tokens are DPoP-bound and each request carries a fresh proof with `ath`; a `use_dpop_nonce` challenge is retried once if the body can be replayed.
- The client sends its token only to the origin of the resource URI. A request to any other origin, or over `http://` without `WithAllowInsecureRequests`, fails with `ErrTargetOutsideResource` and nothing is sent.
- Redirects are not followed: the `3xx` response is returned to the caller, so credentials never go to another host.
- A token response without `expires_in` is never cached or shared; the next request fetches a new token.
- The `ctx` passed to `TokenSource` or `Client` must outlive the source or client: it is used for every token request the source makes later.
- `service.Exchange(ctx, subjectToken, targetURI, scopes...)` performs RFC 8693 token exchange.
- Under `Standard` only, `ServiceConfig.OmitResource` stops sending `resource` and `ServiceConfig.TokenParameters` adds form parameters to client credentials and exchange requests; names the SDK sets (such as `grant_type`, `scope`, `resource`, `subject_token`) are refused. The same-origin rule below still uses the resource URI.
- A token response whose `token_type` is not `Bearer` or `DPoP` (compared case-insensitively) is an `*OAuthError` with code `invalid_response` (RFC 6749 section 7.1).

A resource may answer 401 or 403 with `insufficient_user_authentication`. `isis.ParseChallenge(resp.Header)` returns an `*OAuthError` carrying `MaxAge` and `ACRValues` so the caller can send the user through step-up.

### Account deletions feed

When isis deletes a person, it records the person's `sub` in a feed. A service account that holds the `isis.account_deletions` grant in isis reads it, for example to remove the person's data:

    cursor := loadCursor() // 0 on the first run
    cursor, err := service.HandleDeletedAccounts(ctx, cursor, func(ctx context.Context, deletion isis.AccountDeletion) error {
        return removePerson(ctx, deletion.Subject)
    })
    if err == nil {
        storeCursor(cursor)
    }

- `service.DeletedAccounts(ctx, after)` returns one page (`DeletionsPage{Deletions, Next}`), 100 deletions at most, with `seq` greater than `after`. `service.HandleDeletedAccounts` pages until an empty page and calls the handler for each deletion in order.
- Delivery is at least once. On any error, including one from the handler, `HandleDeletedAccounts` returns 0 and the error: ignore the returned value then and keep your stored cursor. Store the returned cursor only after a nil error, and make the handler idempotent. If one record can never be handled, set it aside (a dead-letter table or log) and carry on: a handler that fails on a record forever blocks every record after it. A 401 `invalid_token` means the cached token was refused; fix the credential or the grant, the client does not drop the token itself.
- The token is for the built-in isis resource (`{issuer}/mcp`) with that scope, kept and renewed by the client; its token requests do not run under the call's context and are bounded only by a `Timeout` on the issuer's HTTP client (the default client has 10 seconds; set one on a client you pass with `WithHTTPClient`). With `ServiceConfig.DPoPKey` set the request is DPoP-bound.
- A refusal is an `*OAuthError` with the response status and the challenge's code (`insufficient_scope` when the grant is missing), else the code of the OAuth error body, else `invalid_response`. A response that breaks the contract (a missing field, a `seq` that does not grow past the cursor, a `next` that is not the last `seq`, a time that is not RFC 3339, an empty subject) is an `*OAuthError` with code `invalid_response`. Go reads `deleted_at` with the standard parser, which rejects a lowercase `t` or `z`; the Rust and TypeScript SDKs accept them (isis sends uppercase).

## Role 3: receiving calls

`examples/resource`.

    resource, err := issuer.Resource(isis.ResourceConfig{URI: "https://api.example.com/v1"})

    mux.Handle("/things", resource.Middleware(handler, isis.RequireScope("read")))

`RequireScope(a, b)` needs every scope; `RequireAnyScope(a, b)` needs at least one (none listed is never met), and its `insufficient_scope` challenge names only the first scope listed, so list the least-privileged scope first.

`ResourceConfig.Audience` is the audience tokens must carry; it defaults to the resource URI, which still drives the metadata URL and the DPoP `htu`.

The resource URI is canonicalised like isis does: scheme and host lower-cased, the default port dropped, the path kept as written (a trailing slash is significant). `Gate` canonicalises its public origin the same way and ignores a trailing slash.

- No credential: 401 with two challenges, `Bearer resource_metadata="..."` (RFC 9728) and `DPoP algs="ES256 RS256 EdDSA", resource_metadata="..."`.
- Invalid token: 401 `invalid_token` under the scheme the caller used. Missing scope: 403 `insufficient_scope`, whose `scope` lists every scope of the first requirement that fails (RFC 6750 section 3); for a `RequireAnyScope` requirement it names only the first scope listed.
- Signing keys, introspection or replay protection unavailable: 503, no challenge.
- Verifying without the middleware: call `resource.Verify(r)` yourself and answer a failure with `resource.Refuse(w, r, err)`, which writes the same status and challenges as `Middleware`. For a verified caller, `requirement.IsMetBy(caller)` checks a `RequireScope` or `RequireAnyScope` requirement and `resource.RefuseScope(w, r, requirement)` writes the 403 `insufficient_scope` answer.
- With `Introspection: &isis.Introspection{ClientID, Auth}` every request is introspected and the introspection response is authoritative for scopes, groups and the key binding. A token that is not a compact JWS (an opaque token) is checked by introspection alone. An answer of inactive is remembered for 30 seconds (keyed by a SHA-256 of the token, at most 4096 entries; when full a new one is not remembered) and the token is refused again without asking isis; active answers and introspection errors are never cached, so a revocation takes effect on the next request.

### DPoP-bound tokens

A token bound to a key (`cnf.jkt`) must arrive as `Authorization: DPoP <token>` with exactly one `DPoP` proof header (RFC 9449). The proof must be a `dpop+jwt` signed with ES256, RS256 (key of 2048 bits or more) or EdDSA, carry its public key, and match the request method, the public URL (query and fragment ignored), the token (`ath`) and the token's `cnf.jkt`; its `iat` must be within 60 seconds of now. A proof header value over 8192 bytes, or a proof header or claims JSON nested deeper than 16 levels, with duplicate members, a lone surrogate, invalid UTF-8 or a number that overflows, is malformed. A proof is accepted once. By default the replay store lives in memory, one per process, shared by every `Issuer`; it holds at most 65536 unexpired proofs and refuses further ones when full. If you run several processes, pass a shared store with `isis.WithReplayStore`:

    type ReplayStore interface {
        Remember(ctx context.Context, key string, expires time.Time) (bool, error)
    }

`Remember` records the key until `expires` and returns `false` when it is already recorded; it must do both atomically. When it returns an error, or the default store is full, the request is refused with `ErrReplayUnavailable` (503). Server-issued DPoP nonces are not required.

The default store fails closed, and its 65536 entries are shared by every resource and issuer in the process. Proofs are only remembered after the token is verified, so anonymous requests take no space, but a single client holding one valid bound token can send enough fresh proofs (about 550 a second) to fill it. Every DPoP request in the process then gets 503 until entries expire. For an exposed resource, pass a shared store sized for your traffic with `isis.WithReplayStore` and rate limit requests per client or token in front of the resource.

- A bound token sent as `Bearer` is refused with `ErrSenderConstrained` (401 `DPoP invalid_token`). The `DPoP` scheme with a token that is not bound is `invalid_token`.
- A bad, missing or replayed proof is `ErrDPoPProof` (401 `DPoP invalid_dpop_proof`); both errors wrap `ErrInvalidToken`.
- With introspection, the token's binding and the introspection result (`cnf.jkt` and `token_type` of `DPoP`) must agree, otherwise the request is refused.

The proof is checked against the public URL, which defaults to the scheme and host of the resource URI plus the request's escaped path; `Host` and `X-Forwarded-*` are never read. Behind a proxy that rewrites the path, set `ResourceConfig.PublicURL` to a function returning the URL the client called.

## Errors

`ErrNoCredential`; `ErrInvalidToken` wrapped by `ErrMalformed`, `ErrWrongType`, `ErrExpired`, `ErrNotYetValid`, `ErrAudience`, `ErrSignature`, `ErrSenderConstrained`, `ErrDPoPProof`; `ErrIssuerMismatch`; `ErrStateMismatch`; `ErrNonceMismatch`; `ErrKeysUnavailable`; `ErrIntrospectionUnavailable`; `ErrNoEndSession`; `ErrDisallowedAlgorithm` (wraps `ErrMalformed`); `ErrStaleAuthentication` and `ErrUnmetACR` (both wrap `ErrInvalidToken`); `ErrInvalidReturnTo`; `ErrInvalidACRValues`; `ErrReservedParameter`; `ErrNoUserInfo`; `ErrSubjectMismatch`; `ErrReplayUnavailable`; `ErrTargetOutsideResource`; `*OAuthError{Code, Description, Status, MaxAge, ACRValues}`.

## Testing your app

`isistest` is an in-process fake issuer with discovery, JWKS, token and introspection endpoints:

    fake := isistest.NewServer(t)
    issuer, _ := isis.Discover(ctx, fake.URL(), isis.WithHTTPClient(fake.HTTPClient()), isis.WithAllowInsecureRequests())
    assertion := fake.AssertionFor("https://app.example.com", isis.Caller{Subject: "u1", Kind: isis.SubjectUser})

`fake.AccessToken`, `fake.LogoutToken`, `fake.RegisterClient` (set `Public: true` for a public client), `fake.Authorize` and `fake.RotateKey` cover the other roles.

For `Standard` profiles the fake adds options and minting helpers:

- Options on `isistest.NewServer`: `WithSigningAlgorithm("ES256")` (or `"EdDSA"`), `WithIssuerPath("/application/o/app/")`, `WithoutSessionID()`, `WithNullSessionID()`, `OmitEndSession()` and `WithoutTokenEndpoint()`.
- `fake.Sign(typ, claims)` signs claims as given; an empty `typ` omits the header. `fake.StandardClaims(audience, lifetime)` returns the registered claims to start from.
- `fake.StandardAccessToken(typ, audience, claims)`, `fake.StandardAssertion(typ, audience, claims)` and `fake.StandardIDToken(clientID, claims)` mint tokens with those claims merged over the registered ones.

The fake serves plain http, so every issuer built against it needs `isis.WithAllowInsecureRequests()`.

## Streams read tickets

Use `ServiceClient.StreamTicket(ctx, resource, streamID, recipient)` with the owning service's existing client authentication, the registered Streams resource, an exact canonical stream ID and an active Isis person ID. The dedicated result provides `IssuedStreamTicket.Value` and `IssuedStreamTicket.Expires`. Send the ticket to Streams over TLS outside URLs and logs. Use the normal service token method for OAuth Bearer access.

Streams readers use `Issuer.StreamTickets(audience)` and `Verify(ctx, ticket, streamID, caller)` with a separately verified person caller. Writers use the gate-verified `Caller.Namespaces` and `Caller.CredentialExpires` and check for the exact namespace and write scope.

    service, err := issuer.Service(isis.ServiceConfig{ClientID: clientID, Auth: isis.PrivateKey(signer, kid)})
    if err != nil {
        return err
    }
    ticket, err := service.StreamTicket(ctx, streamsOrigin, "readable/feed", recipientID)
    if err != nil {
        return err
    }
    return sendToReader(ticket.Value, ticket.Expires)

Use a request-scoped context to cancel discovery and ticket requests.

## Registered application origins

Call `service.IsRegisteredApplicationOrigin(ctx, origin)` to check one canonical browser-serialized origin with isis v0.0.38 or later. The service uses its existing credential and needs the dedicated `isis.application_origins:read` grant for the issuer's built-in resource. A positive result establishes application registration. Access to an application's own data still requires that application's authorization. A refusal or malformed response is an error. The SDK caches the service token and checks the origin with the issuer on each call.
