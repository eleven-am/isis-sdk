# Changelog

## 0.9.5 and Python 0.1.7 (2027-01-02)

Applies to `go/v0.9.5`, `ts/v0.9.5`, `rust/v0.9.5` and `python/v0.1.7`.

- Approval expiry limits effect admission. A started callback can complete after expiry and still follows worker cancellation.
- Pending outcomes report `awaiting_start` or `executing`; executing outcomes omit expiry.
- Distinguish an unregistered approval action from a request with no eligible owner.
- Export a reusable conformance suite for application-owned approval stores.
- Rust compatibility under the patch-only release rule: `Outcome` is now a
  non-exhaustive enum. Use its accessors in place of struct fields, or match
  variants with a wildcard. Matches on `ApprovalError` also need a wildcard.
- TypeScript narrows `ApprovalOutcome` by status and phase. Python uses a union
  of outcome dataclasses. Apps that construct outcomes use the corresponding
  variant. Go keeps the output struct and its existing status values. Use keyed
  Go struct literals to accommodate the new `Phase` field.

## 0.9.4 and Python 0.1.6 (2027-01-02)

Applies to `go/v0.9.4`, `ts/v0.9.4`, `rust/v0.9.4` and `python/v0.1.6`.

- Breaking removal: delete `ConfirmedWithin` and `ConfirmURL`, including
  `confirmedWithin` / `confirmURL` in TypeScript and `confirmed_within` /
  `confirm_url` in Rust and Python. The gate no longer supplies
  `passkey_confirmed_at`, `confirmation_kind` or `confirmation_app_id`.
- Consumer cut-over includes Forseti's profile policy
  (`apps/server/src/application/operations/profile-open-policy.ts` and
  `apps/server/src/adapters/http/profile-confirmation-routes.ts`) and Moriarty's
  Isis integration (`cmd/moriarty-daemon/main.go` and
  `cmd/moriarty-daemon/mcp_stdio.go`). These are migration surfaces. No direct
  calls to the removed SDK helpers were found in the checked local consumer
  refs. Wait for the new Isis image and tagged SDKs before changing consumer
  pins.

## 0.9.3 (2027-01-01)

Applies to the Go module (`go/v0.9.3`), the TypeScript package (`ts/v0.9.3`) and the Rust crate (`rust/v0.9.3`).

- Expose live passkey confirmation on verified Isis gate callers. Add freshness and issuer confirmation URL helpers. Requires Isis v0.0.40 or later.

## Python 0.1.5 (2027-01-01)

Applies to the Python package only (`python/v0.1.5`).

- Expose live passkey confirmation on verified Isis gate callers in the synchronous and asynchronous clients. Add freshness and issuer confirmation URL helpers. Requires Isis v0.0.40 or later.

## 0.9.2 (2026-12-31)

Applies to the Go module (`go/v0.9.2`), the TypeScript package (`ts/v0.9.2`) and the Rust crate (`rust/v0.9.2`).

- Add exact application-origin lookup for authorized services. Requires isis v0.0.38 or later.

## Python 0.1.4 (2026-12-31)

Applies to the Python package only (`python/v0.1.4`).

- Add exact application-origin lookup for authorized services in the synchronous and asynchronous clients. Requires isis v0.0.38 or later.

## 0.9.1 (2026-12-31)

Applies to the Go module (`go/v0.9.1`), the TypeScript package (`ts/v0.9.1`) and the Rust crate (`rust/v0.9.1`).

- Add Streams read-ticket requests in Go, TypeScript and Rust. Go also verifies read tickets and exposes signed namespace ownership on gate callers.

## Python 0.1.3 (2026-12-31)

Applies to the Python package only (`python/v0.1.3`).

- Add Streams read-ticket requests in the synchronous and asynchronous clients.

## Python 0.1.2 (unreleased)

Applies to the Python package only (`python/v0.1.2`).

- The default fetcher sends `User-Agent: isis-sdk-python/<version>` on every request, for both discovery and signing-key downloads. Before, Python sent its default `Python-urllib/3.x`, which a Cloudflare edge in front of an issuer refuses with 403, so discovery failed with "isis is unavailable".
- The package version has one owner, `pyproject.toml`; `isis_sdk.__version__` reads it from the installed metadata.

## Python 0.1.1 (2026-12-28)

Applies to the Python package only (`python/v0.1.1`). No change in behaviour.

- The dependency floors are lower, so `isis-sdk` installs alongside packages that pin older versions, such as LiteLLM 1.108.10: `PyJWT[crypto]>=2.15.0,<3` (was 2.15.1) and `cryptography>=50.0.0` (was 51.0.1).
- CI now also runs the suite on Python 3.11 and 3.15 against the lowest supported versions (`requirements-lowest.txt`), as part of the required `sdk-python-ok` check and before every publish.

## Python 0.1.0 (2026-12-28)

New package `isis-sdk` for Python 3.11 to 3.15 (`python/`, tag `python/v0.1.0`, PyPI trusted publishing from `publish-python.yml`). Use with isis v0.0.33 or newer.

- Gate role: `Issuer.gate(audience).verify` and `verify_optional` check the isis assertion with the same rules as Go, Rust and TypeScript: signature, type, issuer, audience, expiry and leeway, `htm` and `htu` binding, and one-time `jti`.
- Resource role: `Issuer.resource(uri).verify` checks isis `at+jwt` access tokens sent as `Authorization: Bearer`. A DPoP header or a `cnf.jkt` token is refused.
- Both roles return one `Caller`, with the scopes kept verbatim. A sync API and an asyncio API (`isis_sdk.aio`) pass the same tests.
- Signing keys are cached, reloaded on an unknown key id (rate limited), and used for ten minutes during an outage. The replay store is in memory by default; pass a `ReplayStore` shared by all workers (a Redis recipe is in the README).
- `isis_sdk.testing.FakeIssuer` mints assertions and access tokens for tests, and `python/examples/litellm_auth.py` is a LiteLLM `custom_auth` hook built on the gate.
- Not in this release: the gate options `public_path_prefix`, `trusted_proxies` and `session_origins`, the application and calling roles, DPoP verification, introspection, logout, the account-deletions feed and Standard profiles. The conformance suite runs the assertion, access-token, binding, caller, anonymous, JWKS and negative vectors; the other vector files are marked out of scope. One deliberate difference from Go: an `exp` or `auth_time` after the year 9999 is refused as malformed.

## 0.9.0 (2026-12-28)

Applies to the Go module (`go/v0.9.0`), the TypeScript package (`ts/v0.9.0`) and the Rust crate (`rust/v0.9.0`). Use with isis v0.0.33 or newer: it serves the account deletions feed and anonymous access.

### Account deletions feed

Go, TypeScript and Rust: a service account with the `isis.account_deletions` grant in isis reads the feed of deleted people at `GET {issuer}/api/account-deletions`, with a client-credentials token for the built-in isis resource (`{issuer}/mcp`) that the service client keeps and renews, DPoP-bound when the service has a DPoP key.

- Go: `ServiceClient.DeletedAccounts(ctx, after)` and `HandleDeletedAccounts(ctx, after, handle)`, with `AccountDeletion` and `DeletionsPage`.
- TypeScript: `service.deletedAccounts(after)` and `service.handleDeletedAccounts(after, handler)`, with the types `AccountDeletion`, `DeletionsPage` and `DeletionHandler`.
- Rust: `ServiceClient::deleted_accounts(after)` and `handle_deleted_accounts(after, handler)`, with `AccountDeletion`, `DeletionsPage` and `HandleDeletionsError`.
- The handle functions page until an empty page and call the handler per deletion in order. Delivery is at least once: on any error, including the handler's, no cursor is returned (Go returns 0 with the error), so keep your stored cursor, store the cursor only after success and make the handler idempotent.
- A response that breaks the contract (a missing field, a `seq` that does not grow past the cursor, a `next` that is not the last `seq`, a time that is not RFC 3339, an empty subject, a `seq` or `next` above `i64::MAX` in Rust) is an `invalid_response` OAuth error; a refusal carries the challenge's code, such as `insufficient_scope`, else the code of its OAuth error body, else `invalid_response`, with the HTTP status. The subject is an opaque non-empty string, as in UserInfo.
- UserInfo and the feed now share one reading of a resource response. UserInfo's only change: a non-200 answer without a challenge now reports the `error` code of its OAuth error body (when non-empty) instead of always `invalid_response`; the status is unchanged.
- `deleted_at` is read as RFC 3339 with an uppercase `T` and `Z` in Go (its standard parser rejects lowercase) and with either case in Rust and TypeScript; isis sends uppercase. All three reject a leap second (`:60`), and Rust rejects any separator but `T` or `t`.
- The TypeScript feed goes through the issuer's transport, so it has the 10 second timeout (`timeoutMs`) and a 1 MiB response cap. `service.fetch` still sends through the issuer's `fetch` as it is. In Rust, a response body over 1 MiB is now an `Error::Http` for every `ResourceClient::send` call, not only the feed. An oversized feed body is `Error::Http` in Rust, and `invalid_response` in Go and TypeScript, which read the capped body and fail to decode it.
- Go: the token requests of the feed client do not run under the call's context; only a `Timeout` on the issuer's HTTP client bounds them.
- New conformance vector `spec/vectors/v1/account_deletions.json`: pages keyed by `after` and the result of following them.

### Optional mode

For a hosted resource that isis serves with anonymous access (`anonymous_access`), the gate sends no assertion to an anonymous request. Each language now has an optional gate that serves both callers:

- Go: `Gate.VerifyOptional` returns `(Caller, bool, error)` and `Gate.OptionalMiddleware` leaves the context without a caller for an anonymous request.
- Rust: `Gate::verify_request_optional` returns `Result<Option<Caller>, Error>` and `tower::GateLayer::optional` inserts a `Caller` only when there is one.
- TypeScript: `Gate.verifyOptional` resolves to `Caller | undefined`, `Gate.protectOptional` passes `caller | undefined` to the handler, and `optionalGateMiddleware` (from `@eleven-am/isis-sdk/node`) leaves `callerOf` undefined for an anonymous request.

An absent or empty assertion header is anonymous. A present assertion is verified exactly as in the required mode, so an invalid, expired, replayed or mis-bound one is refused and never downgraded to anonymous. A non-empty identity header (the closed list in `anonymous.json`; the `x-isis-vary` hint and other `x-isis-*` headers are ignored) without an assertion is refused as malformed. The trusted-proxy check runs first, so an untrusted peer is refused even when anonymous. The optional middleware, layer and handler add `Vary: Cookie, Authorization` to every response, refusals included, merged with any `Vary` the application sets. The TypeScript handler passes through a response it cannot rebuild, such as a 101.

New conformance vector `spec/vectors/v1/anonymous.json` lists the identity headers and the cases an optional gate must accept or refuse. `callers.json` and `assertion_positive.json` now match the isis contract vectors (`service_socket`).

### Publishing

The crate and the npm package are published from GitHub Actions with trusted publishing, from the `release` environment, when their tag is pushed. Publishing no longer uses a stored crates.io token.

## 0.8.0 (2026-12-26)

### Breaking

Upgrade the issuer to isis v0.0.28 or newer first. Go, TypeScript and Rust now require `jti`, `htm` and `htu` for every isis gate assertion. Rust `verify` and `verify_from_peer` and header-only TypeScript calls now refuse every isis assertion. Use Rust `verify_request` or pass the full request to TypeScript `gate.verify`. Standard profiles keep their gate behavior. All issuer configurations reject clock leeway over 30 seconds.

### Public paths and replay storage

Trusted proxies that remove a fixed path prefix can use `WithPublicPathPrefix` in Go, `publicPathPrefix` in TypeScript or `with_public_path_prefix` in Rust. Test assertion helpers now default to `GET /`. Use the bound helpers for other requests.

The default replay store still holds 65,536 live entries across gate and DPoP. The language guides explain the 503 response at capacity and how to size a shared store.

## 0.7.0

### Changed

- Go, TypeScript and Rust: the gate checks the `htm` and `htu` claims isis now signs into every isis assertion against the request (method, and URL at the public origin with query and fragment ignored, normalised like a DPoP `htu`), and accepts each isis assertion once, keyed by issuer and `jti` in the issuer's replay store and remembered until its `exp` plus the clock leeway has passed, so it cannot be replayed while it still verifies (fail closed when the store cannot record). An assertion with only one of `htm` and `htu` is malformed. Assertions without `htm` and `htu`, from older isis servers, are still accepted without the binding check; replay protection applies to every isis assertion with a `jti`. Neither check applies under a Standard profile, whose gate may send one signed assertion for a whole session.
- Go, TypeScript and Rust: a Standard profile reads a profile claim of the wrong type (such as a numeric `email`) as absent instead of refusing the token.
- Go, TypeScript and Rust: the introspection of an inactive token is remembered for 30 seconds (key: SHA-256 of the token, at most 4096 entries), so a repeated inactive token costs one introspection call. Active answers and errors are never cached.
- Conformance vectors: new `spec/vectors/v1/assertion_binding.json` lists the method and request target each assertion binding must accept.
- TypeScript: `gate.verify` also takes a request (`Request` or an object with `headers`, `method` and `url`); a bare header source is refused for an isis assertion that carries `htm` or `htu`. `gateMiddleware` and `gate.protect` pass the request.
- Rust: new `Gate::verify_request(&Parts, peer)`, which `GateLayer` uses. New `TokenFailure::WrongMethod`, `TokenFailure::WrongTarget` and `TokenFailure::Replayed`.
- Go: `Gate.Verify` and `Gate.Middleware` answer 503 for `ErrReplayUnavailable`.
- TypeScript: the gate and the resource verifier accept a token at exactly `exp` plus the clock leeway and refuse it one millisecond later, as in Go and Rust (they refused it at that instant). ID tokens and other JWTs checked through oauth4webapi still refuse at that instant.
- Conformance vectors `assertion_positive.json`, `callers.json` and `negative.json` carry `htm` and `htu`.

### Breaking

- Rust: `Gate::verify` and `Gate::verify_from_peer` refuse (`TokenFailure::Malformed`) an isis assertion that carries `htm` or `htu`; use `verify_request`. `TokenFailure` has the new variants `WrongMethod`, `WrongTarget` and `Replayed`.
- TypeScript: `InvalidTokenReason` has the new members `wrong_htm`, `wrong_htu` and `replayed`. `Gate.verify` takes the request (`Request` or an object with `headers`, `method` and `url`) instead of only headers; a bare header source works only for an unbound assertion. `issuer.gate` passes the gate the public origin, issuer and replay store, so a `Gate` constructed by hand needs them.
- Go and TypeScript: the issuer refuses a clock leeway below zero, and TypeScript one that is not a finite number of seconds; a TypeScript leeway of NaN used to switch the expiry check off.
- Go, TypeScript and Rust: an isis assertion is accepted once, so verify each request once and read the caller from the context afterwards; verifying the same request twice is refused as a replay.

## 0.6.1

Go module (`go/v0.6.1`), TypeScript package (`ts/v0.6.1`) and Rust crate (`rust/v0.6.1`).

### Added

- Go, TypeScript and Rust: the `amr` claim of the verified token (isis puts it only in ID tokens) on the caller (`Caller.AMR`, `caller.amr`, `Caller::amr`), next to `acr`. It is nil, `undefined` or empty when the token carries none, as access tokens and gate assertions do, and a value that is not a list of strings is malformed.
- The four RFC 8176 values isis emits as constants: `pwd`, `otp`, `pop` and `mfa` (`isis.AMRPassword`, `AMR_PASSWORD`, `isis_sdk::AMR_PASSWORD` and the like). They follow isis v0.0.27, which stops emitting its internal method names; decide on `acr` and treat `amr` as informative.
- `isistest`, the TypeScript `FakeIssuer` login and the Rust `testing` mint can issue `amr`.
- Profile vectors: the isis ID-token case carries `acr` and `amr`, and a non-array `amr` is malformed.

## 0.6.0

Go module (`go/v0.6.0`), TypeScript package (`ts/v0.6.0`) and Rust crate (`rust/v0.6.0`).

### Added

- Go: `Caller.CredentialExpires`, read from the gate assertion's `credential_exp` claim. Zero means unknown (an older isis, or an access token, whose `Expires` already is the deadline).
- Go: `RequireAnyScope(scopes...)` next to `RequireScope`. `Requirement.IsMetBy` and the `insufficient_scope` refusal follow the mode; an any-of refusal names only the first listed scope.
- Go: gate options `WithTrustedProxies(prefixes...)` (refuses a peer outside the prefixes with `ErrUntrustedSource`) and `WithSessionOrigins(origins...)` (refuses a session caller with another `Origin` with `ErrCrossOrigin`). Both are opt-in and answer 403 from `Gate.Middleware`.
- Go: `CanonicalOrigin(string) string`, now exported: `scheme://host[:port]` lower-cased, default port dropped, no path. Gate audiences keep their path-preserving canonicalisation internally. `WithSessionOrigins` accepts only absolute http(s) origins without path, query or fragment, or `null`; `WithTrustedProxies` refuses invalid and IPv4-mapped prefixes (list IPv4 prefixes as IPv4) and compares a peer without its IPv6 zone.
- Go, TypeScript and Rust: a failed gate verification returns no caller. A malformed `credential_exp` fails an isis-profile assertion as malformed (a float is truncated to seconds, a result of zero is unknown, and a value beyond years 1 to 9999 is malformed) and is never read under a standard profile.
- Go: `Caller.HasGroup(name)`.
- TypeScript: `caller.credentialExpires` (a `Date`, `undefined` when the claim is absent or the profile is `standard`), `requireAnyScope(...scopes)`, the `issuer.gate(audience, { trustedProxies, sessionOrigins })` options (CIDR strings; `UntrustedSourceError` and `CrossOriginError`, both answered 403 by `gate.refusal`, `gate.protect` and `gateMiddleware`), the exported `canonicalOrigin(raw)` and `hasGroup(caller, name)`. The request peer is passed explicitly: `gate.verify(source, peer)`, `gate.protect(handler, peerOf)`; `gateMiddleware` reads `request.socket.remoteAddress`.
- Rust: `Caller::credential_expires` (`Option<SystemTime>`), `Requirement::any_scope`, `Gate::with_trusted_proxies` (with the new `IpPrefix`) and `Gate::with_session_origins` (`Error::UntrustedSource` and `Error::CrossOrigin`, both answered 403 by `Gate::refusal`), `Gate::verify_from_peer(headers, peer)`, the exported `canonical_origin` and `Caller::has_group`. `GateLayer` reads the peer from a bare `SocketAddr` in the request extensions by default; `GateLayer::with_peer_extractor` takes a `fn(&Extensions) -> Option<IpAddr>` for servers that insert something else, such as axum's `ConnectInfo<SocketAddr>`.

## 0.5.0

Applies to the Go module (`go/v0.5.0`), the TypeScript package (`ts/v0.5.0`) and the Rust crate (`rust/v0.5.0`).

### Breaking

- `Refresh` / `refresh` takes the subject of the sign-in being refreshed. An ID token in the answer whose `sub` differs fails with `ErrSubjectMismatch` / `SubjectMismatchError` / `Error::SubjectMismatch` and no tokens are returned (OpenID Connect Core section 12.2). An answer without an ID token is accepted, and an empty expected subject is a configuration error. `auth_time` equality and the nonce are not compared.

Migration: pass the subject from sign-in.

- Go: `app.Refresh(ctx, refreshToken, signedIn.Caller.Subject)`
- TypeScript: `await app.refresh(refreshToken, signedIn.caller.subject)`
- Rust: `app.refresh(&refresh_token, &signed_in.caller.subject).await`

### Added

- Go: `Resource.Refuse`, `Resource.RefuseScope` and `Requirement.IsMetBy`, so an application that calls `Verify` itself answers with the same status and `WWW-Authenticate` challenges as `Middleware`. TypeScript (`refusal`, `isMetBy`) and Rust (`refusal`, `refusal_for_scope`, `is_met_by`) already had them.

### Changed

- The `profiles v1` refresh vectors name `expectedSubject` on every case and add `subject_mismatch` and `subject_match_without_id_token`.
- The subject mismatch errors no longer say they concern UserInfo only.

## 0.4.0

Applies to the Go module (`go/v0.4.0`), the TypeScript package (`ts/v0.4.0`) and the Rust crate (`rust/v0.4.0`).

### Breaking

- A token response whose `token_type` is not `Bearer` or `DPoP` (case-insensitive) is refused as `invalid_response`; the accepted value is returned as `Bearer` or `DPoP` in both SDKs (TypeScript returned `bearer` and `dpop` before) (RFC 6749 sections 5.1 and 7.1; RFC 9449 section 5). TypeScript now reports a refusal as an `OAuthError`.
- ID tokens, at sign-in and on refresh, need `iat`; several audiences need `azp`, and a present `azp` must equal the client id (OpenID Connect Core sections 2 and 3.1.3.7).
- ID tokens, at sign-in and on refresh, need a non-empty `sub`. `at_hash`, when present and not `null`, must match the access token, and a mismatch is `malformed`. A `null` `azp` counts as absent.
- A UserInfo response without `sub` is `invalid_response`.
- TypeScript: `Requirement.missingFrom` is replaced by `Requirement.isMetBy`, which returns a boolean.
- An ID token issued further in the future than the issuer's leeway is refused as not yet valid.
- Go: ID token `nbf` uses the issuer's leeway instead of a fixed 5 minutes, and ID token failures are the SDK's typed errors.
- TypeScript: a missing or ill-typed ID token claim, the nonce included, is an `InvalidTokenError` with reason `malformed`.
- `refresh` verifies a returned ID token and fails when it is invalid (OpenID Connect Core section 12.2); TypeScript now checks its signature. Go no longer returns `id_token` in the token's `Extra`.
- An `insufficient_scope` challenge lists every scope of the first failing requirement, not only the missing ones (RFC 6750 section 3).
- An empty resource URI is no longer sent as `resource=` (RFC 8707 section 2).
- TypeScript: `Caller` has a required `groupsStated` field, so code that builds a `Caller` itself (for example for `FakeIssuer`) must set it.

### Added

- Rust: the `isis-sdk` crate (`rust/`), async, with the gate, resource, application and service roles, DPoP with the nonce retry, introspection, `private_key_jwt`, RFC 8693 token exchange, back-channel logout and tower layers (`tower` feature), a `FakeIssuer` (`testing` feature), and integration scenarios against a real isis stack. It passes every shared vector in `spec/`. Minimum Rust version 1.88.

- `App.UserInfo` / `app.userInfo` (OpenID Connect Core section 5.3), refusing a `sub` other than the expected one; `userinfo_endpoint` in the issuer metadata (`UserInfoEndpoint` / `userInfoEndpoint`, https unless insecure requests are allowed). Errors: `ErrNoUserInfo` and `ErrSubjectMismatch`; `UserInfoUnavailableError` and `SubjectMismatchError`.
- `SignIn.Parameters` / `parameters`: extra authorization parameters; names the SDK sets are refused with `ErrReservedParameter` / `ReservedParameterError` (OpenID Connect Core section 3.1.2.1).
- `Caller.GroupsStated` / `caller.groupsStated`: tells an absent groups claim from an empty one.
- `Standard` profile: `ClientAssertionAudience` / `clientAssertionAudience` (`issuer` by default, or `endpoint`) for `private_key_jwt` (RFC 7523 section 3).
- `Standard` profile: `ServiceConfig.OmitResource` and `TokenParameters` / `omitResource` and `tokenParameters`.
- Profile vectors: `authorization.json`, `token-response.json`, `token-request.json`, `refresh.json`, `challenges.json`, `logout.json`, `userinfo.json`, an `okta` profile and new `groups`, `positive`, `negative` and `client-auth` cases.

### Fixed

- The shared contract vector `logout_token_positive.json` is re-synced with isis 0.0.24, whose logout tokens always carry `sid`; the `without_session_id` case is gone. Both SDKs still accept a logout token with only `sub` (OpenID Connect Back-Channel Logout 1.0 section 2.4).
- Go: a query already on the authorization or end-session endpoint is kept (RFC 6749 section 3.1; OpenID Connect RP-Initiated Logout section 2).
- `Standard` back-channel logout accepts `typ` `JWT`, `application/jwt` or none, as well as `logout+jwt` (OpenID Connect Back-Channel Logout 1.0 sections 2.4 and 2.6). The isis profile still requires `logout+jwt`.

## 0.3.0

Applies to the Go module (`go/v0.3.0`) and the TypeScript package (`ts/v0.3.0`).

### Breaking

- `StandardProfile.AccessTokenType` (`accessTokenType`) is replaced by the optional `AccessTokenTypes` (`accessTokenTypes`), a list that defaults to `["at+jwt"]`. An access token carrying `nonce`, `at_hash` or `c_hash` is refused only when every configured type is `at+jwt`.
- A `Standard` profile without `Algorithms` now accepts the asymmetric algorithms discovery advertises (RS, PS and ES 256, 384 and 512, and `EdDSA`), not a fixed list. With none advertised, including through `NewIssuer` / `createIssuer` without `SigningAlgorithms`, only `RS256` is accepted. An issuer advertising only unusable algorithms is a construction error.
- The issuer is compared exactly, including a trailing slash. A discovery document naming a different issuer is refused.
- A token whose `cnf` claim has no `jkt` is refused on every surface.
- `groups` is always a list, empty when the claim is absent. Read the raw claims to tell an absent claim from an empty one.
- Sign-in enforces the `MaxAge` and `ACRValues` it asked for: a missing or old `auth_time`, or a missing or different `acr`, fails.
- `ReturnTo` is limited to 2048 bytes.
- `ACRValues` joined with spaces are limited to 256 bytes (`ErrInvalidACRValues`, `InvalidAcrValuesError`).
- A positive `MaxAge` below one second is sent as `max_age=1`, never `max_age=0`.
- A blank access token type is a configuration error in both SDKs.
- An ID token with a claim of the wrong type is refused as malformed even when it also fails the requested authentication.
- The service client sends its token only to the origin of the resource, and never over `http://` unless insecure requests are allowed.
- DPoP replay protection fails closed: a replay store that errors or is full refuses the request with 503. The default store holds at most 65536 unexpired proofs and no longer evicts the oldest. It is shared by the whole process, so one client with a valid bound token can fill it and cause 503 for all DPoP requests until entries expire; for exposed resources use a shared replay store sized for the traffic and rate limit requests.
- TypeScript: `Caller` has a required `claims` field, so code that builds a `Caller` itself (for example for `FakeIssuer`) must pass `claims: {}`.

### Added

- Public clients: `isis.PublicClient()` / `publicClient()` for sign-in with PKCE only. `Service` and introspection refuse them.
- TypeScript exports the `Claims` type.
- `Caller.Claims(&into)` in Go and `caller.claims` in TypeScript expose the verified claims. Go returns an error for a `Caller` you built yourself.
- `WithReplayStore` / `replayStore`: supply a shared store (`Remember` / `remember`) for DPoP proofs.
- `Issuer.Ready(ctx)` / `issuer.ready()` loads the signing keys for readiness checks.
- `IssuerMetadata` takes `SigningAlgorithms`, `TokenEndpointAuthMethods` and `IntrospectionEndpointAuthMethods` (TypeScript `signingAlgorithms`, `tokenEndpointAuthMethods`, `introspectionEndpointAuthMethods`); TypeScript `Issuer` exposes `algorithms` and `openIdConnect`.
- Under `Standard`: RFC 8414 discovery for resources and service clients when there is no OpenID Connect document (`App` refuses such issuers); `client_secret_post` when the provider does not offer `client_secret_basic`; `preferred_username` as the display name when `name` is absent; a single-string groups claim as a one-item list; a list-valued `scope`.
- `email_verified` accepts `"true"` and `"false"`.
- Errors: `ErrStaleAuthentication`, `ErrUnmetACR`, `ErrReplayUnavailable`, `ErrTargetOutsideResource` in Go; `ReplayUnavailableError`, `TargetOutsideResourceError` and the reasons `stale_authentication` and `unmet_acr` in TypeScript.
- Test fakes: public clients and `WithIssuerPath` / `issuerPath`.
- Profile vectors: `client-auth.json`, `discovery.json`, an `authentik` profile and new token and groups cases. The generator moved to `spec/profiles/generator`.

### Fixed

- Providers whose issuer ends in a slash, such as Authentik, can be discovered and verified.
- Requests to the issuer no longer follow redirects, and Go checks the issuer URL before fetching anything.
- A token response without `expires_in` is no longer cached or shared.
- Go reports `AuthTime` and `ACR` the same way as TypeScript.

### CI

- Go and TypeScript tests run on every relevant change, and the profile vectors are checked against the generator.
- Publishing runs only from a tag matching the package version. Actions are pinned by commit (checkout v7.0.1, setup-node v7.2.0, setup-go v6.5.0, setup-bun v2.2.0) and npm to 11.16.0.

## 0.2.0

Applies to the Go module (`go/v0.2.0`) and the TypeScript package (`ts/v0.2.0`).

### Added

- Profiles. `ProfileIsis` / `PROFILE_ISIS` is the default and reads isis tokens as before. `isis.Standard` / `standardProfile` verifies tokens from any OIDC or OAuth provider: configurable algorithms (`RS256`, `ES256` and `EdDSA` by default, `none` and `HS*` refused), access token `typ`, gate assertion type and header, and a groups claim path. Pass it with `WithProfile` / `profile`.
- Standard-profile claims: `Kind` is a service when `sub` equals `client_id`; scopes come from `scope` or `scp` (list or space-separated string); `Credential` is fixed per surface; groups are read from a path of object member names.
- `ResourceConfig.Audience` (`audience`) sets the audience a resource expects; it defaults to the resource URI, which still drives the metadata URL and the DPoP `htu`.
- Opaque access tokens: with introspection configured, a token that is not a compact JWS is verified by introspection alone, including the DPoP binding.
- `ES256` and `EdDSA` signature verification under a `Standard` profile.
- Test fakes: `WithSigningAlgorithm`, `WithoutSessionID`, `OmitEndSession`, `WithoutTokenEndpoint`, `Sign`, `StandardClaims`, `StandardAccessToken`, `StandardAssertion` and `StandardIDToken` in Go `isistest`; `signingAlgorithm`, `withoutSessionId`, `omitEndSession`, `withoutTokenEndpoint`, `sign`, `standardClaims`, `standardAccessToken`, `standardAssertion` and `standardIDToken` in TypeScript `testing`.
- `spec/profiles/v1`: profile conformance vectors, generated by `go/internal/cmd/profilevectors`, verified by both SDKs.
- Examples: a Pomerium gate in Go and TypeScript.
- Go: `ErrDisallowedAlgorithm` (wraps `ErrMalformed`) for a token signed with an algorithm the profile does not allow.

### Breaking

- Go: `ProfileIsis` is a function, `isis.ProfileIsis()`, so it cannot be reassigned. `WithProfile` refuses a `Profile` that did not come from `ProfileIsis()` or `Standard`, including the zero value. TypeScript: `Profile` is an opaque, frozen class created only by `PROFILE_ISIS` and `standardProfile`; `createIssuer` refuses any other object.
- An access token carrying `nonce`, `at_hash` or `c_hash` (the ID-token-only claims) is refused as malformed in both SDKs. The resource audience must be an API identifier that never equals a client id; a provider issuing ID tokens with none of these claims under a shared audience is prevented only by audience separation.
- Token types follow RFC 7515 section 4.1.9 in both SDKs under `Standard`: the generic `JWT` matches an absent `typ`, `JWT` or `application/jwt`; the configured access token type matches case-insensitively and `at+jwt` equals `application/at+jwt`. Under `Standard`, a `typ`, `kid`, introspection `iss` or `sid` that is JSON `null` (or an empty `kid`) is treated as absent; an explicitly empty `Algorithms` or `GroupsClaim` list is a configuration error, while an omitted one means the default.
- Go: introspection `iss` is required and must match under the isis profile; under `Standard` it is optional but must match when present (an empty `iss` is a mismatch). `aud` is accepted as a string or a list.
- A null member in the isis `groups` claim is malformed.
- `scp` as a list keeps its members verbatim in both SDKs (TypeScript no longer splits them); a non-string or `null` member is malformed.
- A compact JWS is exactly three non-empty base64url segments in both SDKs; any other token goes to introspection, or is malformed without it.
- `kid` is required when the key set holds several keys and optional when it holds exactly one, in both SDKs.
- TypeScript: `issuer.gate('')` throws, like Go. An empty `ResourceConfig.audience` means unset in both SDKs and falls back to the resource URI.
- TypeScript: an empty `sid` at sign-in is refused under the isis profile, like Go.

- Go: `Issuer.Gate` returns `(*Gate, error)`; it fails when the profile has no assertion settings or the audience is empty.
- Go: under the isis profile an ID token without `sid` is refused at sign-in, matching TypeScript.
- Go: `Discover` and `NewIssuer` refuse an `http://` issuer or endpoint unless `WithAllowInsecureRequests` is set, matching TypeScript.
- Go: the tolerance for go-oidc's scheme-less Google issuer (`accounts.google.com`) is removed; the issuer must match exactly.
- TypeScript: `SignedIn.sessionId` is optional; it is absent when a `standard` provider sends no `sid`.
- TypeScript: `App.signOutUrl` throws `EndSessionUnavailableError` and Go `SignOutURL` returns `ErrNoEndSession` when the issuer advertises no `end_session_endpoint`.
- `NewIssuer` / `createIssuer` no longer require `token_endpoint`; `App` and `Service` check for it when created.
- TypeScript: https is enforced on every endpoint you provide, not only on the issuer and the JWKS URI.

## 0.1.2

Applies to the Go module (`go/v0.1.2`) and the TypeScript package (`ts/v0.1.2`).

### Added

- DPoP verification in `Resource`: a token bound with `cnf.jkt` is accepted only under the `DPoP` scheme with a proof that matches the method, public URL, access token and key, and that has not been seen before. The same rules apply in local and introspection modes.
- `NewIssuer` (Go) and `createIssuer` (TypeScript) build an issuer from known metadata without a network call. `Discover` fetches the metadata document and then builds the issuer the same way.
- `Caller.AuthTime` and `Caller.ACR` (TypeScript: `authTime`, `acr`) for people, from local access tokens and from introspection. They are empty for services and for callers that arrive through the gate.
- A stable reason code on every DPoP proof refusal (`DPoPProofError.ProofReason` in Go, `DPoPProofError.proofReason` in TypeScript), shared by both SDKs and by the vectors in `spec/dpop/v1/proofs.json`.
- Resource challenges: every `DPoP` challenge line carries `algs="ES256 RS256 EdDSA"`, and a binding disagreement between the token and introspection is refused as a DPoP `invalid_token`.

- Test helpers for DPoP proofs share one name in both SDKs: `ParseDPoPProof`, `ProofOf`, `AccessTokenHash`, `SignDPoPProof` and `ProofThumbprint` in Go `isistest`; `parseDPoPProof`, `proofOf`, `accessTokenHash`, `signDPoPProof` and `proofThumbprint` in TypeScript `testing`.

### Changed

- The proof `htu` is compared with RFC 3986 syntax- and scheme-based normalisation: scheme and host are lowercased, the default port is dropped, an empty path becomes `/`, dot segments are removed, percent-encoding is normalised, and the query and fragment are ignored. A backslash is never a path separator.
- A DPoP proof is parsed strictly in both SDKs: a header value over 8192 bytes, JSON nested deeper than 16 levels, duplicate members, lone surrogates, invalid UTF-8 and overflowing numbers in the header or the claims are malformed.
- The DPoP replay store is one per process in both SDKs; in Go it is shared by every `Issuer`.
- Go: `Middleware` under `http.StripPrefix` derives the public URL from the original request path.
- Go: a NumericDate with a fraction is accepted in the proof `iat` and in `exp` and `auth_time`.
- Signing keys are no longer kept indefinitely during an outage. They expire 10 minutes after the last successful fetch (replacing keep-last-keys); past that, verification fails with `ErrKeysUnavailable` / `KeysUnavailableError` and the resource answers 503.

### Breaking

- TypeScript: `Resource.verify` takes a `Request` or `{ headers, method, url }`. Bare headers are no longer accepted.
- Go: a key max age over 10 minutes needs a matching `WithKeyExpiry`; the issuer refuses a key expiry shorter than the key max age.
- TypeScript: a `keyMaxAgeMs` over 10 minutes needs a matching `keyExpiryMs`; the issuer refuses a key expiry shorter than the key max age.
