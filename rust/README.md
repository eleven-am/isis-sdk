# isis-sdk for Rust

Rust client for applications and services that sit behind [isis](https://github.com/eleven-am/isis). It implements the isis contract in `spec/` and the standards it builds on, so an application never parses tokens or headers by hand. The API is async and mirrors the Go and TypeScript SDKs.

Minimum supported Rust version: 1.88 (edition 2024). License: GPL-3.0-only.

## Start

    [dependencies]
    isis-sdk = "0.4"

| Feature   | Default | Gives you                                                                                           |
| --------- | ------- | --------------------------------------------------------------------------------------------------- |
| `reqwest` | yes     | `ReqwestClient`, the default `HttpClient` (rustls, no redirects, 10 second timeout, 1 MiB response cap) |
| `tower`   | no      | `GateLayer`, `ResourceLayer` and `BackChannelLogout` for axum, hyper and any tower stack            |
| `testing` | no      | `FakeIssuer` and token minting for your tests                                                       |

Without `reqwest`, pass your own `HttpClient` to `IssuerOptions::http_client`.

## Discover the issuer

    use isis_sdk::{Issuer, IssuerOptions};

    let issuer = Issuer::discover("https://isis.example.com", IssuerOptions::new()).await?;

Create one `Issuer` per process; every role hangs off it. It fetches discovery once and shares one signing-key cache and one DPoP replay store. `Issuer::new(IssuerMetadata { .. }, options)` builds the same issuer from endpoints you already know, with no request. `issuer` and `jwks_uri` are required there; the roles that need other endpoints refuse to start without them.

Options: `http_client`, `replay_store`, `allow_insecure_requests`, `profile`, `leeway` (30 seconds by default), `clock`, `key_max_age`, `key_refetch_interval` and `key_expiry`. During an issuer outage verification continues on the last fetched keys for ten minutes after the last successful fetch, then fails closed.

The issuer is compared exactly, byte for byte, including a trailing slash: give `discover` the string the provider publishes. A discovery document that names any other issuer is refused with `Error::IssuerMismatch`. `issuer.ready().await` loads the signing keys, for readiness probes. Requests to the issuer never follow redirects.

When an issuer has no `/.well-known/openid-configuration` and the profile is a standard one, discovery reads the RFC 8414 document instead. Such an issuer serves `resource` and `service`; `app` refuses it, because sign-in needs OpenID Connect.

The issuer and every endpoint must use `https://` unless `allow_insecure_requests()` is set.

## Profiles

An issuer verifies tokens under one profile. `Profile::isis()` is the default. `Profile::standard(StandardProfile { .. })` builds a profile for any other OIDC or OAuth provider:

    use isis_sdk::{IssuerOptions, Profile, StandardProfile};

    let profile = Profile::standard(StandardProfile {
        access_token_types: Some(vec!["at+jwt".to_owned()]),
        ..StandardProfile::default()
    })?;
    let options = IssuerOptions::new().profile(profile);

The fields of `StandardProfile` are `algorithms`, `access_token_types`, `assertion_type`, `assertion_header`, `groups_claim`, `client_assertion_audience` and the like; the rustdoc of the type lists each one. Their meaning, defaults and the provider recipes (Keycloak, Authentik, Google, Pomerium, Cloudflare Access, Okta, Entra ID, Auth0) are the same as in the [Go](../go/README.md) and [TypeScript](../ts/README.md) READMEs; the shared vectors in `spec/profiles/v1` pin them.

## The caller

Every role yields a `Caller`: `subject`, `kind` (`SubjectKind::User` or `Service`), `credential` (`Session`, `UserKey` or `Oauth`), `client_id`, `scopes`, `groups`, `groups_stated`, `person`, `service`, `actor` (the `act.sub` of a delegated token), `token_id`, `expires`, `auth_time`, `credential_expires`, `acr` and `amr`. `amr` is the `amr` claim of the verified token (isis puts it only in ID tokens): empty when absent (access tokens and gate assertions carry none) and a malformed token when it is not a list of strings. isis emits only RFC 8176 values, available as `AMR_PASSWORD` (`pwd`), `AMR_ONE_TIME_PASSWORD` (`otp`), `AMR_PROOF_OF_POSSESSION` (`pop`) and `AMR_MULTI_FACTOR` (`mfa`); decide on `acr`, treat `amr` as informative and ignore values you do not know. `groups` is empty when the token has none; `groups_stated` tells an absent claim from an empty one. `caller.has_scope("x")`, `caller.has_group("x")` and `caller.raw_claims()` read the rest. `credential_expires` is the `credential_exp` claim of a gate assertion and is `None` when an older isis does not send it (isis sends it only in gate assertions; a non-numeric value is a malformed token, a float is truncated to seconds) (and under a standards profile): `None` means unknown, never "does not expire". Bound live sockets by it. Access tokens do not carry it; `expires` already is their deadline.

With the `tower` feature the layers put the `Caller` in the request extensions; in axum extract it with `Extension<Caller>`.

## Role 2: an app behind the gate

`examples/gate.rs`. isis signs an identity assertion into `X-Isis-Assertion`. The gate verifies it and nothing else: plain `x-isis-*` headers are never read, so a request that bypasses the proxy is refused with 401.

    let gate = issuer.gate("https://app.example.com")?;
    let app = Router::new().route("/", get(handler)).layer(GateLayer::new(gate));

`issuer.gate` fails when the profile has no assertion settings or the audience is empty. `gate.verify_request(&parts, None).await` returns the `Caller` without a layer, and `gate.refusal(&error)` builds the response to send. The audience must equal the application's registered public origin.

**Use isis v0.0.28 or newer before upgrading this SDK.** For the isis profile, `gate.verify_request(&parts, peer).await` requires a full request and a signed assertion with a nonempty `jti`, the exact request method in `htm` and the normalized public URL in `htu`. Verification ignores the query and fragment. A missing claim, mismatch or duplicate ID is refused. Verify once per request and pass the resulting caller downstream. A proxy retry needs a fresh assertion. A Standard profile can reuse an assertion for an entire session. It skips binding and replay checks and ignores the public path prefix. Issuer clock leeway defaults to 30 seconds. Configuration outside 0–30 seconds is rejected.

If a trusted proxy strips `/apps/books` and forwards `/library`, restore the public path with this fixed prefix.

    let gate = issuer.gate("https://app.example.com")?.with_public_path_prefix("/apps/books")?;

The verifier reads `Parts.uri.path()` at the gate layer. Axum rewrites that path inside `Router::nest`. Include the mount prefix on an inner layer and omit it on an outer layer that sees the original path. Use `verify_request` for isis. The headers-only `verify` and `verify_from_peer` methods are for Standard profiles.

With a prefix configured, the incoming path must start with a slash and contain no literal or percent-encoded dot segments. The root `/` maps to the prefix itself, so `/apps/books` and `/apps/books/` remain distinct. Preserve the original public path if both routes are needed. The configured prefix begins with a slash and contains nonempty ASCII segments using letters, digits, hyphens, periods, underscores or tildes. Dot segments and a trailing slash are invalid. The prefix never changes the configured origin. Forwarded headers do not supply it. The default test assertion helper signs `GET /`. Use `assertion_bound_to` to sign another method or the full public URL.

**Replay capacity.** By default, every issuer and gate in the process shares one 65,536-entry replay store with DPoP. Each issuer and ID pair is retained through expiry plus leeway. With a 60-second lifetime and the default 30-second leeway, about 730 new gate requests per second sustained for 90 seconds can fill an otherwise empty store. DPoP traffic reduces that headroom. New requests requiring a record fail closed with HTTP 503 at capacity or on storage failure. For replicas configure `replay_store` with one shared implementation that atomically checks and records each ID. Size it for peak combined traffic and the applicable retention windows.

Two opt-in checks:

    let gate = issuer
        .gate("https://app.example.com")?
        .with_trusted_proxies(["10.0.0.0/8".parse()?])?
        .with_session_origins(["https://app.example.com"])?;

- `with_trusted_proxies(prefixes)` takes `IpPrefix` values (`"10.0.0.0/8".parse()`) and accepts a request only when its peer address is inside one; any other fails with `Error::UntrustedSource` (403 from `refusal`). An IPv4-mapped IPv6 peer is read as IPv4. Behind a load balancer the peer is the balancer, so list it too. Pass the peer with `gate.verify_request(&parts, peer)`; `GateLayer` reads it from a bare `SocketAddr` in the request extensions, which your server or an earlier layer must insert; with axum, serve with `into_make_service_with_connect_info::<SocketAddr>()` and call `GateLayer::new(gate).with_peer_extractor(|extensions| extensions.get::<axum::extract::ConnectInfo<SocketAddr>>().map(|connection| connection.0.ip()))`, and `gate.verify(&headers)` has none, so it refuses everything once proxies are set. An empty list, or an IPv4-mapped IPv6 prefix (list IPv4 prefixes as IPv4), is `Error::Configuration`.
- `with_session_origins(origins)` refuses a request whose credential is a session when it carries an `Origin` header that is not one of `origins`, with `Error::CrossOrigin` (403). Each origin must be an absolute `http` or `https` origin without path, query or fragment (one trailing slash is allowed), or `null`; anything else is `Error::Configuration`. Origins are compared after `canonical_origin`, which is exported and returns `scheme://host[:port]` lower-cased with the default port dropped. `null` is refused. Bearer-token and key callers are not checked, because the gate reads those only from `Authorization`. An empty list is `Error::Configuration`.

### Anonymous access

For a resource that isis serves to anyone (an anonymous-access resource), the gate sends no assertion to a visitor who is not signed in. `GateLayer::optional(gate)` serves both: the inner service finds a `Caller` in the request extensions only for a signed-in request. `gate.verify_request_optional(&parts, peer)` returns `Result<Option<Caller>, Error>` for the same decision without the layer.

- An absent or empty assertion is anonymous (`Ok(None)`). A present assertion is verified exactly as `verify_request` does, so an invalid, expired, replayed or mis-bound one is an error (401) and never downgraded to anonymous.
- A request with no assertion but a non-empty identity header (the closed list in `spec/vectors/v1/anonymous.json`; the `x-isis-vary` hint is not one) is refused as `TokenFailure::Malformed`, because the gate would have sent the assertion with them. The peer check runs first.
- Every response, refusals included, lists `Cookie` and `Authorization` in `Vary`, merged with any `Vary` the inner service sets.
- The application still owes the rest: mark responses that differ by caller `Cache-Control: private`, and refuse anonymous writes yourself.

## Role 1: an application that signs users in

`examples/app.rs`.

    let app = issuer.app(AppConfig {
        client_id: "web".to_owned(),
        auth: ClientAuth::Secret(secret),
        redirect_url: "https://app.example.com/callback".to_owned(),
        scopes: vec!["profile".to_owned(), "email".to_owned(), "offline_access".to_owned()],
        state_key,
    })?;

`state_key` is 32 random bytes shared by all replicas; it seals the flow cookie.

- `app.sign_in(&SignIn { return_to: "/".into(), ..Default::default() }, &mut response_headers)` returns the authorization URL to redirect to and appends a sealed `__Host-` flow cookie holding state, nonce and the S256 PKCE verifier. `return_to` must be empty or a local path. `prompt`, `max_age`, `acr_values` and `parameters` request re-authentication or extra authorization parameters; names the SDK sets are refused with `Error::ReservedParameter` before any cookie is set.
- `app.complete(&request_parts, &mut response_headers).await` checks the state, the RFC 9207 `iss` parameter, exchanges the code, verifies the ID token and nonce, clears the flow cookie, and returns `SignedIn { caller, tokens, session_id, return_to }`.
- `app.refresh(&refresh_token, &signed_in.caller.subject).await` returns the rotated tokens, with the refreshed ID token verified; an ID token with another `sub` fails with `Error::SubjectMismatch` and an empty expected subject is `Error::Configuration` (OpenID Connect Core section 12.2). Its `auth_time` is not compared with the sign-in's, because isis renews it after a step-up in the same session, and its `nonce` is not compared, because the original is not kept. Store the new refresh token. Migrating from 0.4: pass `&signed_in.caller.subject` as the second argument.
- `app.user_info(&access_token, &expected_subject).await` reads UserInfo and refuses another `sub`.
- `app.sign_out_url(&id_token, &post_logout_uri, &state)` builds the RP-initiated logout redirect, or fails with `Error::NoEndSession`.
- `app.back_channel_logout(request, handler).await` answers a back-channel logout request and passes a verified `LogoutNotice` to your handler; with the `tower` feature `BackChannelLogout::new(app, handler)` is a ready service. The handler must be idempotent; the SDK keeps no replay cache.

`ClientAuth::PrivateKey(signing_key)` replaces the secret for `private_key_jwt`; `ClientAuth::Public` signs in with PKCE only. A public client cannot be a service or introspect.

## Role 3: calling a protected resource

`examples/service.rs`.

    let service = issuer.service(ServiceConfig::new(client_id, ClientAuth::Secret(secret)))?;
    let client = service.client("https://api.example.com/v1", &["read".to_owned()]);
    let response = client.send(request).await?;

- `service.token_source(resource, scopes)` uses client credentials with the RFC 8707 `resource` parameter. It renews 60 seconds before expiry, fetches once under concurrency, and never caches a token that came without `expires_in`.
- `service.client(resource, scopes)` attaches the token to each request. With `ServiceConfig::dpop_key(SigningKey)` tokens are DPoP-bound and each request carries a fresh proof with `ath`; a `use_dpop_nonce` answer is retried once, on the token endpoint and on the resource.
- The client sends its token only to the origin of the resource. Another origin, or `http://` without `allow_insecure_requests`, fails with `Error::TargetOutsideResource` before anything is sent. Redirects are never followed.
- `service.exchange(subject_token, target, scopes).await` performs RFC 8693 token exchange.
- Under a standard profile `ServiceConfig::omit_resource()` stops sending `resource`, and `token_parameter(name, value)` adds a form parameter; names the SDK sets are refused.
- A token response whose `token_type` is not `Bearer` or `DPoP` is an `Error::OAuth` with code `invalid_response`. A body over 1 MiB is an `Error::Http`, where Go and TypeScript report `invalid_response`.

`parse_challenge(response.headers())` reads an `insufficient_user_authentication` challenge, with `max_age` and `acr_values`, so the caller can send the user through step-up.

### Account deletions feed

When isis deletes a person, it records the person's `sub` in a feed. A service that holds the `isis.account_deletions` grant in isis reads it, for example to remove the person's data:

    let cursor = service
        .handle_deleted_accounts(stored_cursor, |deletion| async move {
            remove_person(&deletion.subject).await
        })
        .await?;
    store_cursor(cursor);

- `service.deleted_accounts(after).await` returns one page (`DeletionsPage { deletions, next }`), 100 deletions at most, with `seq` greater than `after`. `service.handle_deleted_accounts(after, handler)` pages until an empty page and awaits the handler for each `AccountDeletion` in order.
- Delivery is at least once. On any error, including one from the handler (`HandleDeletionsError::Handler`), no cursor is returned: keep your stored cursor and make the handler idempotent. If one record can never be handled, set it aside (a dead-letter table or log) and carry on: a handler that fails on a record forever blocks every record after it. A 401 `invalid_token` means the cached token was refused; fix the credential or the grant, the client does not drop the token itself.
- The token is for the built-in isis resource (`{issuer}/mcp`) with that scope, kept and renewed by the service. With `ServiceConfig::dpop_key` the request is DPoP-bound.
- A refusal is an `Error::OAuth` with the response status and the challenge's code (`insufficient_scope` when the grant is missing), else the code of the OAuth error body, else `invalid_response`. A response that breaks the contract (a missing field, a `seq` that does not grow past the cursor, a `next` that is not the last `seq`, a time that is not RFC 3339, an empty subject, a `seq` or `next` above `i64::MAX`) is an `Error::OAuth` with code `invalid_response`.

## Role 3: receiving calls

`examples/resource.rs`.

    let resource = issuer.resource(ResourceConfig::new("https://api.example.com/v1"))?;
    let layer = ResourceLayer::new(resource, vec![Requirement::scopes(["read"])]);

`ResourceConfig::audience` sets the audience tokens must carry; it defaults to the resource URI, which still drives the metadata URL and the DPoP `htu`. `introspection(Introspection { client_id, auth })` introspects every token, and a token that is not a compact JWS is checked by introspection alone. An answer of inactive is remembered for 30 seconds (keyed by a SHA-256 of the token, at most 4096 entries; when full a new one is not remembered) and the token is refused again without asking the issuer; active answers and introspection errors are never cached, so a revocation takes effect on the next request. `public_url` supplies the URL the client called when a proxy changes the host or path.

- No credential: 401 with `Bearer resource_metadata="..."` (RFC 9728) and a `DPoP` challenge. Invalid token: 401 `invalid_token`. Missing scope: 403 `insufficient_scope`, listing every scope of the first requirement that fails. `Requirement::scopes([a, b])` needs every scope; `Requirement::any_scope([a, b])` needs at least one (none listed is never met), and its challenge names only the first scope listed, so list the least-privileged scope first.
- Signing keys, introspection or replay protection unavailable: 503 without a challenge.
- A DPoP-bound token must arrive as `Authorization: DPoP` with exactly one proof (RFC 9449); a bound token sent as Bearer is refused, and a proof is accepted once. The default replay store is in memory, shared by every `Issuer` in the process and bounded to 65536 proofs; run several processes with a shared `ReplayStore` passed to `IssuerOptions::replay_store`. When the store errors or is full the request is refused as unavailable.
- `resource.verify(&parts).await` returns the `Caller` without a layer, and `resource.refusal(&error, &parts)` builds the response.

## Errors

`Error` is non-exhaustive and distinguishes `NoCredential`, `InvalidToken { failure, .. }` (with `TokenFailure` such as `Expired` or `BadSignature`), `StateMismatch`, `NonceMismatch`, `IssuerMismatch`, `KeysUnavailable`, `IntrospectionUnavailable`, `ReplayUnavailable`, `OAuth(OAuthError)`, `Configuration` and `Http`. Display messages never include tokens, secrets or keys; `Tokens` redacts them in `Debug` too.

## Testing your app

With the `testing` feature, `FakeIssuer` is an in-memory issuer with discovery, JWKS and token minting:

    let fake = FakeIssuer::new()?;
    let issuer = fake.issuer(IssuerOptions::new()).await?;
    let assertion = fake.assertion_for("https://app.example.com", &Caller::new("u1", SubjectKind::User, Credential::Session))?;

`fake.access_token_for`, `fake.sign`, `fake.standard_claims`, `fake.rotate_key`, `fake.set_available` and `testing::dpop_proof` cover the other roles. Integration tests against a real isis stack live in `tests/integration` and skip unless `ISIS_SDK_IT_ISSUER` is set; `go/integration/README.md` describes the stack.

## Streams read tickets

Use `ServiceClient::stream_ticket(resource, stream_id, recipient).await` with the owning service's existing client authentication, the registered Streams resource, an exact canonical stream ID and an active Isis person ID. The dedicated result provides the ticket value and expiry. Send the ticket to Streams over TLS outside URLs and logs. Use the normal service token method for OAuth Bearer access.

    let service = issuer.service(ServiceConfig::new(client_id, ClientAuth::PrivateKey(signing_key)))?;
    let ticket = service.stream_ticket(streams_origin, "readable/feed", recipient_id).await?;
    send_to_reader(ticket.value, ticket.expires_at).await?;

Drop the in-flight future to cancel the request. Handle a refused request before delivering a ticket.

## Registered application origins

Call `service.is_registered_application_origin(origin).await` to check one canonical browser-serialized origin with isis v0.0.38 or later. The service uses its existing credential and needs the dedicated `isis.application_origins:read` grant for the issuer's built-in resource. A positive result establishes application registration. Access to an application's own data still requires that application's authorization. A refusal or malformed response is an error. The SDK caches the service token and checks the origin with the issuer on each call.
