# @eleven-am/isis-sdk

TypeScript client for applications and services that sit behind [isis](https://github.com/eleven-am/isis). It implements the isis contract in `spec/` and the standards it builds on, so an application never parses tokens or headers by hand.

Supported runtime: Node.js 22.12 or newer (tested on Node 22). The root export uses only Web platform APIs (`fetch`, `Request`, `Response`, Web Crypto), so it also runs where those exist; Node adapters live in `@eleven-am/isis-sdk/node`.

## Install

    npm install @eleven-am/isis-sdk

The package is ESM only.

## Discover the issuer

One `discover` per process builds an `Issuer`; every role hangs off it.

```ts
import { discover } from '@eleven-am/isis-sdk';

const issuer = await discover('https://isis.example.com');
```

All roles produce the same `Caller`: `subject`, `kind` (`user` or `service`), `credential`, `scopes`, `groups`, `claims`, and `person` or `service` details. `groups` is always a list, empty when the token carries none. `groupsStated` is true when the claim at the groups path is present and not `null`, including `[]`, so it tells an absent claim from an empty one. `claims` holds the verified claims, frozen; use it to read a claim the SDK does not expose.

The issuer is compared exactly, byte for byte, including a trailing slash: give `discover` the issuer string the provider publishes. Authentik, for example, publishes `https://authentik.example.com/application/o/app/` with the slash, and leaving it off fails with `IssuerMismatchError`. A discovery document that names any other issuer is refused.

`issuer.ready()` loads the signing keys, so a readiness probe can report the issuer as usable before the first request. Requests to the issuer never follow redirects.

When an issuer has no `/.well-known/openid-configuration` (404) and the profile is `standard`, `discover` reads the RFC 8414 document at `/.well-known/oauth-authorization-server` instead. Such an issuer serves `resource` and `service`; `app` refuses it, because sign-in needs OpenID Connect.

`discover` and `createIssuer` refuse an `http://` issuer or endpoint unless `allowInsecureRequests` is set; every endpoint you provide must be https.

## Profiles

An `Issuer` verifies tokens under one profile. `PROFILE_ISIS` is the default and needs no configuration. `standardProfile` builds a profile for any other OIDC or OAuth provider; pass it as `profile`.

```ts
import { discover, standardProfile } from '@eleven-am/isis-sdk';

const profile = standardProfile({ accessTokenTypes: ['at+jwt'] });
const issuer = await discover('https://idp.example.com', { profile });
```

| Field                     | Default                   | Meaning                                                                                                                                                         |
| ------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `algorithms`              | what discovery advertises | Signing algorithms accepted. When set, it wins over discovery. Only RS, PS and ES (256, 384, 512) and `EdDSA` are allowed; `none` and `HS*` are never accepted. |
| `accessTokenTypes`        | `['at+jwt']`              | The accepted access token `typ` values: media types such as `at+jwt`, or `JWT`. An empty list or a blank value throws.                                          |
| `assertionType`           | none                      | The `typ` of the gate assertion. Set together with `assertionHeader`, or not at all.                                                                            |
| `assertionHeader`         | none                      | The request header that carries the assertion. Needed by `issuer.gate`, which throws without it.                                                                |
| `groupsClaim`             | `['groups']`              | Where the groups are, as a list of object member names: `['realm_access', 'roles']` reads `realm_access.roles`.                                                 |
| `clientAssertionAudience` | `'issuer'`                | The `aud` of a `private_key_jwt` client assertion: the issuer, or `'endpoint'` for the URL of the endpoint being called.                                        |

What each setting means:

- `PROFILE_ISIS` accepts `RS256` only, `typ` `at+jwt` for access tokens and `isis-assertion+jwt` for assertions, the header `x-isis-assertion`, and the isis claims (`subject_type` and `credential`, and `sid` at sign-in) exactly as before.
- Signing algorithms come from `algorithms` when you set it. Otherwise they are the accepted algorithms that discovery advertises (`id_token_signing_alg_values_supported`), or `RS256` when it advertises none. An issuer that advertises only algorithms the SDK refuses is a construction error. `issuer.algorithms` lists what is accepted.
- Client authentication with `clientSecret` is `client_secret_basic`, or `client_secret_post` when `token_endpoint_auth_methods_supported` offers post and not basic. Introspection uses `introspection_endpoint_auth_methods_supported`, or the token endpoint list when it is absent. `PROFILE_ISIS` always uses basic.
- A person with no `name` claim takes `preferred_username` as the display name.
- `accessTokenTypes` entries are compared as media types (RFC 7515 section 4.1.9): case-insensitive, and `at+jwt` equals `application/at+jwt`, in the configured value as well as in the token. The generic type `JWT` (or `application/jwt`) matches an absent `typ`, `JWT` or `application/jwt`; a `typ` that is present but not a string, or a media type not in the list, is refused. `PROFILE_ISIS` compares `typ` exactly.
- The audience rule: every token must carry the expected audience, as a string or as a member of a list. A resource expects `ResourceConfig.audience`; an empty or missing value means the resource `uri` is used. `issuer.gate` throws for an empty audience; a `standard` gate compares the audience literally, with no canonicalisation. An isis gate canonicalises its public origin.
- An ID token is never an access token. Two defences apply, and the second is not complete. First, the resource audience must be an API identifier that never equals any client id (an ID token's audience is the client id). Second, when every configured access token type is `at+jwt`, the SDK refuses an access token that carries `nonce`, `at_hash` or `c_hash`, the claims OpenID Connect Core defines for ID tokens only, as malformed. If you accept `JWT` or another type, or a provider issues ID tokens with none of these claims, audience separation is the only protection.
- `kind` under `standard`: a token whose `sub` equals its `client_id` is a service; anything else is a user. Keycloak service accounts have a `sub` that is the service account user, not the client, so they read as users there. Entra app-only tokens also read as users. Read `caller.claims` if you need another signal such as `idtyp` or `azp`.
- `credential` is fixed by the surface: `session` for `app` and `gate`, `oauth` for `resource`. The isis-only claims (`credential`, `subject_type`, `service_name`, `service_slug`, `owner_id`) are ignored, and a service has an empty `service` object.
- Scopes come from `scope`, as a space-separated string or a list; if it is absent or empty, from `scp` as a list or a space-separated string. The members of a list are kept verbatim, with no splitting; a member that is not a string (or is `null`) is malformed.
- The groups path is a list of names. A missing claim gives an empty list; a single string is a one-item list; a value that is not an object partway along the path, or a final value that is neither a string nor a list of strings, is malformed. Delimited strings are not split. `PROFILE_ISIS` accepts only a list.
- `SignedIn.sessionId` is always present under isis, and `undefined` when the provider sends no `sid` under `standard`.
- With `introspection` configured on a resource, a token that is not a compact JWS is verified only by introspection; a compact JWS is exactly three non-empty base64url segments, and without introspection anything else is malformed. The response must be active and carry the expected audience. Its `iss` is required and must match under `PROFILE_ISIS`, and optional but must match when present under `standard`. A DPoP binding is checked against the introspected `cnf.jkt`. An answer of inactive is remembered for 30 seconds (keyed by a SHA-256 of the token, at most 4096 entries; when full a new one is not remembered) and the token is refused again without asking isis; active answers and introspection errors are never cached, so a revocation takes effect on the next request.
- `email_verified` may be a boolean, `"true"` or `"false"`; anything else is malformed.
- A token whose `cnf` claim has no `jkt` is malformed on every surface.
- A token without `kid` verifies only when the key set holds exactly one key; with several keys `kid` is required and a token without it fails as `unknown_kid`.
- A provider with no `end_session_endpoint` makes `app.signOutUrl` throw `EndSessionUnavailableError`.
- Back-channel logout works under every profile. `PROFILE_ISIS` requires `typ` `logout+jwt`; `standard` also accepts `JWT`, `application/jwt` or no `typ` (OpenID Connect Back-Channel Logout 1.0 does not make `typ` a validation step).

### Provider examples

Check these against your deployment: provider settings differ between versions and configurations.

Client assertions and token requests differ between providers (from provider documentation, not tested against live deployments here):

- Okta and Authentik document the endpoint URL as the `private_key_jwt` audience: set `clientAssertionAudience: 'endpoint'`.
- Entra ID takes no RFC 8707 `resource`: set `omitResource` on the service and ask for the scope `<app-id-uri>/.default`.
- Auth0 selects the API with `audience`: set `tokenParameters: { audience: api }` on the service for client credentials and `parameters: { audience: api }` on `signIn`.

Keycloak (access tokens use `typ` `JWT`; groups live in a role claim, not `groups`):

```ts
const profile = standardProfile({
  accessTokenTypes: ['JWT'],
  groupsClaim: ['realm_access', 'roles'],
});
const issuer = await discover('https://keycloak.example.com/realms/main', { profile });
```

Authentik (the `groups` claim comes from its scope mapping; confirm the access token `typ`; keep the trailing slash of the issuer):

```ts
const profile = standardProfile({ accessTokenTypes: ['at+jwt', 'JWT'] });
const issuer = await discover('https://authentik.example.com/application/o/app/', { profile });
```

Google (sign-in with `app`; Google's access tokens are opaque, so do not use it as a `resource` issuer):

```ts
const profile = standardProfile({ accessTokenTypes: ['JWT'] });
const issuer = await discover('https://accounts.google.com', { profile });
```

Pomerium (`examples/pomerium.ts`): the assertion is ES256, in `X-Pomerium-Jwt-Assertion`, its audience is the route host, and its issuer is the bare route host.

```ts
const profile = standardProfile({
  algorithms: ['ES256'],
  accessTokenTypes: ['JWT'],
  assertionType: 'JWT',
  assertionHeader: 'X-Pomerium-Jwt-Assertion',
});
const issuer = createIssuer(
  { issuer: routeHost, jwksUri: `https://${routeHost}/.well-known/pomerium/jwks.json` },
  { profile },
);
const gate = issuer.gate(routeHost);
```

Cloudflare Access (the assertion is RS256 in `Cf-Access-Jwt-Assertion`; the audience is the application's AUD tag, which Access may send as a list; keys at `/cdn-cgi/access/certs`):

```ts
const profile = standardProfile({
  algorithms: ['RS256'],
  accessTokenTypes: ['JWT'],
  assertionType: 'JWT',
  assertionHeader: 'Cf-Access-Jwt-Assertion',
});
const issuer = createIssuer(
  {
    issuer: `https://${team}.cloudflareaccess.com`,
    jwksUri: `https://${team}.cloudflareaccess.com/cdn-cgi/access/certs`,
  },
  { profile },
);
const gate = issuer.gate(audTag);
```

For Cloudflare the `iat` is the start of the session, so a long session still verifies as long as `exp` has not passed. The Authentik and Google details above and the exact Keycloak claim layout are unverified against live deployments here.

## Role 1: application

Authorization code flow with PKCE, ID token verification, refresh, RP-initiated logout and back-channel logout.

```ts
import { clientSecret } from '@eleven-am/isis-sdk';

const app = issuer.app({
  clientId: process.env.APP_CLIENT_ID!,
  auth: clientSecret(process.env.APP_CLIENT_SECRET!),
  redirectUrl: 'https://app.example.com/callback',
  scopes: ['profile', 'email', 'offline_access'],
  stateKey, // 32 random bytes that seal the sign-in flow cookie
});

// GET /login
const headers = new Headers();
const location = await app.signIn(headers, { returnTo: '/dashboard' });
headers.set('location', location);
return new Response(null, { status: 302, headers });

// GET /callback
const signedIn = await app.complete(request, headers); // signedIn.caller, .tokens, .idToken, .sessionId

// refresh with rotation, sign-out, back-channel logout
const tokens = await app.refresh(signedIn.tokens.refreshToken!, signedIn.caller.subject);
const signOut = app.signOutUrl(signedIn.idToken, 'https://app.example.com/signed-out', 'state');
const endSessions = app.backChannelLogout((notice) => revoke(notice.sessionId, notice.subject));
```

`returnTo` must be empty or a local path of at most 2048 bytes, otherwise `signIn` throws `InvalidReturnToError`. `signIn` also takes `prompt`, `maxAgeSeconds` (a positive value below one second is sent as `max_age=1`) and `acrValues` (at most 256 bytes joined with spaces, otherwise `InvalidAcrValuesError`), and `parameters` adds other authorization parameters, such as `login_hint`, `audience` or `resource`; an empty name or one the SDK sets (`response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`, `acr_values`, `request`, `request_uri`, `response_mode`) throws `ReservedParameterError` before any cookie is set. A query already on the authorization or end-session endpoint is kept (RFC 6749 section 3.1). `complete` enforces them: with `maxAgeSeconds` set, an ID token without `auth_time` is refused and an older authentication fails with the reason `stale_authentication`; with `acrValues` set, a missing or different `acr` fails with `unmet_acr`.

The ID token needs `iat`, needs `azp` when it has several audiences, and any `azp` must equal the client id (`null` counts as absent). It needs a non-empty `sub`, and an `at_hash`, when present, must match the access token. A missing or ill-typed claim, the nonce included, is an `InvalidTokenError` with reason `malformed`. `app.refresh` verifies a refreshed ID token the same way, signature included, without the nonce, `maxAgeSeconds` and `acrValues` checks, and does not expose it. `expectedSubject` is `signedIn.caller.subject`; an ID token with another `sub` makes `app.refresh` throw `SubjectMismatchError` and return no tokens, and an empty `expectedSubject` throws `IsisError` (OpenID Connect Core section 12.2). Its `auth_time` is not compared with the sign-in's, because isis renews it after a step-up in the same session, and its `nonce` is not compared, because the original is not kept. Migrating from 0.4: `app.refresh(refreshToken, signedIn.caller.subject)`.

`app.userInfo(accessToken, expectedSubject)` reads the UserInfo endpoint (OpenID Connect Core 5.3) and resolves to `{ subject, person?, groups, groupsStated, claims }`. `expectedSubject` is `signedIn.caller.subject`; another `sub` throws `SubjectMismatchError`. An issuer without `userinfo_endpoint` throws `UserInfoUnavailableError`, a refusal is an `OAuthError`, and only JSON responses are accepted, not signed or encrypted ones. Nothing calls it automatically.

An application with no secret uses `auth: publicClient()`, which signs in with PKCE only (`token_endpoint_auth_method=none`). `service` and resource introspection refuse a public client.

`examples/app.ts` is a complete server.

## Role 2: gate

An application served behind the isis proxy gate receives a signed identity assertion from the proxy. `issuer.gate(publicOrigin)` verifies it.

```ts
const gate = issuer.gate('https://app.example.com');
const handler = gate.protect((request, caller) => Response.json({ subject: caller.subject }));
```

`issuer.gate` throws when the profile has no assertion settings. `gate.verify(request)` returns the `Caller` or throws; `gate.refusal(failure)` gives the status and headers to send.

**Use isis v0.0.28 or newer before upgrading this SDK.** For the isis profile, `gate.verify(request)` requires a full request and a signed assertion with a nonempty `jti`, the exact request method in `htm` and the normalized public URL in `htu`. Verification ignores the query and fragment. A missing claim, mismatch or duplicate ID is refused. Verify once per request and pass the resulting caller downstream. A proxy retry needs a fresh assertion. A Standard profile can reuse an assertion for an entire session. It skips binding and replay checks and ignores the public path prefix. Issuer clock leeway defaults to 30 seconds. Configuration outside 0–30 seconds is rejected.

If a trusted proxy strips `/apps/books` and forwards `/library`, restore the public path with this fixed prefix.

    const gate = issuer.gate('https://app.example.com', { publicPathPrefix: '/apps/books' });

The verifier reads the path from the supplied `request.url`. Express rewrites `req.url` inside a mounted router. Append the router's mount path to `publicPathPrefix` after any prefix removed by the proxy. If you pass `req.originalUrl`, omit the router's mount path and keep only the prefix removed by the proxy.

A Fetch `Request` already contains a normalized URL. Fetch resolves literal and percent-encoded dot segments before verification. For example, both `/../admin` and `/%2e%2e/admin` reach the verifier as `/admin`, which binds to `/apps/books/admin` with the prefix above. To reject dot segments before normalization, pass the raw request URL alongside the method and headers.

With a prefix configured, the path visible to the verifier must start with a slash and contain no literal or percent-encoded dot segments. The root `/` maps to the prefix itself, so `/apps/books` and `/apps/books/` remain distinct. Preserve the original public path if both routes are needed. The configured prefix begins with a slash and contains nonempty ASCII segments using letters, digits, hyphens, periods, underscores or tildes. Dot segments and a trailing slash are invalid. The prefix never changes the configured origin. Forwarded headers do not supply it. The default test assertion helper signs `GET /`. Use `assertionBoundTo` to sign another method or the full public URL.

**Replay capacity.** By default, every issuer and gate in the process shares one 65,536-entry replay store with DPoP. Each issuer and ID pair is retained through expiry plus leeway. With a 60-second lifetime and the default 30-second leeway, about 730 new gate requests per second sustained for 90 seconds can fill an otherwise empty store. DPoP traffic reduces that headroom. New requests requiring a record fail closed with HTTP 503 at capacity or on storage failure. For replicas configure `replayStore` with one shared implementation that atomically checks and records each ID. Size it for peak combined traffic and the applicable retention windows.

`caller.credentialExpires` comes from the gate assertion's `credential_exp` claim and is `undefined` when an older isis does not send it (isis sends it only in gate assertions; a non-numeric value is `InvalidTokenError` `malformed`, a float is truncated to seconds) (and under a `standard` profile, which never reads the claim): `undefined` means unknown, never "does not expire". Bound live sockets by it, not by a guessed lifetime. Access tokens do not carry it; `expiresAt` already is their deadline. `hasGroup(caller, name)` reports group membership.

Two opt-in checks come with the gate options:

```ts
const gate = issuer.gate('https://app.example.com', {
  trustedProxies: ['10.0.0.0/8'],
  sessionOrigins: ['https://app.example.com'],
});
```

- `trustedProxies` (CIDR strings) accepts a request only when its peer address is inside a listed prefix; any other peer, or none, fails with `UntrustedSourceError` (403). An IPv4-mapped IPv6 peer is read as IPv4. Behind a load balancer the peer is the balancer, so list it too. The peer is not part of a `Request`, so pass it: `gate.verify(headers, peer)`, `gate.protect(handler, (request) => peer)`. `gateMiddleware` reads `request.socket.remoteAddress`.
- `sessionOrigins` refuses a request whose credential is a session when it carries an `Origin` header that is not one of the listed origins, with `CrossOriginError` (403). Each origin must be an absolute `http` or `https` origin without path, query or fragment (one trailing slash is allowed), or `null`. Origins are compared after `canonicalOrigin`, which is exported and returns `scheme://host[:port]` lower-cased with the default port dropped. `null` is refused. Bearer-token and key callers are not checked, because the gate reads those only from `Authorization`.

An empty list, a prefix that is not valid CIDR or is an IPv4-mapped IPv6 prefix (list IPv4 prefixes as IPv4), or an invalid origin makes `issuer.gate` throw `IsisError`. A peer that is IPv4-mapped or carries an IPv6 zone is compared without the mapping or zone.

### Anonymous access

For a resource that isis serves to anyone (an anonymous-access resource), the gate sends no assertion to a visitor who is not signed in. `gate.protectOptional((request, caller) => ...)` serves both: `caller` is `undefined` for an anonymous request. `gate.verifyOptional(request, peer?)` resolves to `Caller | undefined` for the same decision, and `optionalGateMiddleware(gate)` from `@eleven-am/isis-sdk/node` leaves `callerOf(request)` undefined for an anonymous request.

- An absent or empty assertion is anonymous. A present assertion is verified exactly as `verify` does, so an invalid, expired, replayed or mis-bound one is refused (401) and never downgraded to anonymous.
- A request with no assertion but a non-empty identity header (the closed list in `spec/vectors/v1/anonymous.json`; the `x-isis-vary` hint is not one) is refused with `InvalidTokenError` (`malformed`), because the gate would have sent the assertion with them. `trustedProxies` is checked first.
- Every response, refusals included, carries `Vary: Cookie, Authorization`, merged with any `Vary` the handler sets (Node: at `writeHead`). A response the runtime cannot rebuild, such as a 101 upgrade, passes through unchanged. A response with immutable headers, such as one returned by `fetch` in Node (Bun's are mutable), is rebuilt with its status, headers and body, but the copy has an empty `url` and `redirected` false, which only the runtime can set; record them before returning the upstream response.
- The application still owes the rest: mark responses that differ by caller `Cache-Control: private`, and refuse anonymous writes yourself.

### What the isis gate answers, and browser clients

There is no browser client. A single-page app must not hold tokens. Behind the gate, the proxy answers requests that carry no valid session as follows:

| Situation                                                  | Answer                                                                                     |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| No session, request is not a navigation                    | `401`, `content-type: application/json`, body `{"error":"sign_in_required"}`               |
| Confirmation needed, request is not a navigation           | `401`, `application/json`, body `{"error":"confirmation_required"}`, no `WWW-Authenticate` |
| No session or confirmation needed, request is a navigation | `302` to the handshake                                                                     |
| Forbidden                                                  | `403`, empty body                                                                          |
| Dependency failure                                         | `503`, empty body                                                                          |

A request is a navigation when `Sec-Fetch-Mode` is `navigate`. When that header is absent, it is a navigation only if the method is `GET` and `Accept` contains `text/html`.

The `sign_in_required` response carries `WWW-Authenticate: Bearer resource_metadata="..."` only when the application hosts registered resources; the challenge scheme is `DPoP` with the accepted `algs` when the resource requires DPoP.

When an API call from the page receives `sign_in_required` or `confirmation_required`, the page must do a top-level navigation to the gated page itself (`window.location.assign(location.href)`), not a `fetch`; the gate then redirects through the handshake. An application that is its own backend-for-frontend (Role 1) keeps the session itself and defines its own `401` for its API routes.

## Role 3: calling and receiving

A service calls protected resources with client credentials. Tokens are cached and renewed, DPoP is used when a `dpopKey` is configured, and a DPoP nonce challenge is retried once.

```ts
import { clientSecret, privateKey } from '@eleven-am/isis-sdk';

const service = issuer.service({ clientId, auth: clientSecret(secret) });
// or: auth: privateKey(signingKey, 'key-id') for private_key_jwt
const reply = await service.fetch(
  'https://api.example.com',
  'things.read',
)('https://api.example.com/things');
const exchanged = await service.exchange(
  userAccessToken,
  'https://other.example.com',
  'other.read',
);
```

The RFC 8707 `resource` parameter is sent with client credentials and exchange requests, except for an empty URI. Under `standard` only, `omitResource: true` stops sending it and `tokenParameters` adds form parameters to both requests; names the SDK sets (such as `grant_type`, `scope`, `resource`, `subject_token`) are refused. The same-origin rule below still uses `resource`. A `private_key_jwt` assertion's audience is the issuer unless the profile sets `clientAssertionAudience`.

`service.fetch(resource, ...scopes)` returns a function with the `fetch` signature, with these rules:

- The token is sent only to the origin of `resource`. A request to any other origin, or over `http://` without `allowInsecureRequests`, throws `TargetOutsideResourceError` and nothing is sent.
- A token response whose `token_type` is not `Bearer` or `DPoP` (compared case-insensitively) is an `OAuthError` with code `invalid_response` (RFC 6749 section 7.1).
- A token response without `expires_in` is never cached or shared; the next request fetches a new token.
- Redirects are not followed: the `3xx` response is returned to the caller, so credentials never go to another host.
- Calls use the `fetch` you passed to `discover` as it is, with no timeout and no limit on the response size, because your own resource may answer with a large or streamed body; pass an `AbortSignal` in `init` to set a timeout. The account deletions feed, whose answer is small, goes through the issuer's transport instead, with its `timeoutMs` and a 1 MiB cap.

A protected resource verifies bearer tokens locally, or by introspection when configured (an opaque token is checked by introspection alone), and answers with RFC 6750 and RFC 9728 challenges. An `insufficient_scope` challenge lists every scope of the first requirement that fails. `audience` is the audience tokens must carry; it defaults to `uri`, which still drives the metadata URL and the DPoP `htu`.

```ts
import { clientSecret, requireScope } from '@eleven-am/isis-sdk';

const resource = issuer.resource({
  uri: 'https://api.example.com',
  introspection: { clientId, auth: clientSecret(secret) },
});
const handler = resource.protect(
  (request, caller) => Response.json({ who: caller.subject }),
  requireScope('things.read'),
);
```

### Account deletions feed

When isis deletes a person, it records the person's `sub` in a feed. A service that holds the `isis.account_deletions` grant in isis reads it, for example to remove the person's data:

```ts
const cursor = await service.handleDeletedAccounts(await loadCursor(), async (deletion) => {
  await removePerson(deletion.subject);
});
await storeCursor(cursor);
```

- `service.deletedAccounts(after)` resolves to one page (`{ deletions, next }`), 100 deletions at most, with `seq` greater than `after`. `service.handleDeletedAccounts(after, handler)` pages until an empty page and awaits the handler for each `AccountDeletion` (`seq`, `subject`, `deletedAt`) in order. Both check `after` with `Number.isSafeInteger`. JSON numbers are read as integers whatever their spelling, so `1.0` is the integer 1, and `deletedAt` is a `Date`, which keeps milliseconds.
- Delivery is at least once. On any error, including one thrown by the handler, `handleDeletedAccounts` rejects and returns no cursor: keep your stored cursor and make the handler idempotent. If one record can never be handled, set it aside (a dead-letter table or log) and carry on: a handler that fails on a record forever blocks every record after it. A 401 `invalid_token` means the cached token was refused; fix the credential or the grant, the client does not drop the token itself.
- The token is for the built-in isis resource (`{issuer}/mcp`) with that scope, kept and renewed by the service. With a `dpopKey` the request is DPoP-bound.
- A refusal is an `OAuthError` with the response status and the challenge's code (`insufficient_scope` when the grant is missing), else the code of the OAuth error body, else `invalid_response`. A response that breaks the contract (a missing field, a `seq` that is not a safe integer greater than the cursor, a `next` that is not the last `seq`, a time that is not RFC 3339, an empty subject) is an `OAuthError` with code `invalid_response`.

### DPoP-bound tokens

A resource accepts `Authorization: DPoP <token>` with a `DPoP` proof header as well as `Authorization: Bearer <token>`. A token carrying `cnf.jkt` must come with a proof that satisfies RFC 9449: the proof is signed with the key the token is bound to, names the request method and public URL, carries the SHA-256 hash of the token (`ath`), is at most 60 seconds old, and has not been seen before. Accepted proof algorithms are `ES256`, `RS256` and `EdDSA`; RSA keys need 2048 bits. A bound token presented as `Bearer`, and an unbound token presented as `DPoP`, are refused.

The proof names the URL the client called, which behind a proxy is not the URL your process sees. The SDK therefore never reads `Host` or `X-Forwarded-*`: the public URL is the origin of the resource `uri` plus the request path (query and fragment are ignored). Set `publicUrl` when the client calls an address other than the resource `uri`:

```ts
const resource = issuer.resource({
  uri: 'https://api.example.com',
  publicUrl: (request) => `https://edge.example.com${new URL(request.url).pathname}`,
});
```

With introspection configured, the introspection response decides the binding: it must report `cnf.jkt` with `token_type` `DPoP`, and agree with the token.

Proofs are remembered for two minutes. By default they are held in memory, one store per process, holding at most 65536 unexpired proofs and refusing further ones when full. If you run several processes, pass a shared store as `replayStore` to `discover` or `createIssuer`:

```ts
interface ReplayStore {
  remember(key: string, expiresAt: Date): Promise<boolean>;
}
```

`remember` records the key until `expiresAt` and resolves to `false` when it is already recorded; it must do both atomically. When it fails, or the default store is full, the request is refused with `ReplayUnavailableError` (503).

The default store fails closed, and its 65536 entries are shared by every resource and issuer in the process. Proofs are only remembered after the token is verified, so anonymous requests take no space, but a single client holding one valid bound token can send enough fresh proofs (about 550 a second) to fill it. Every DPoP request in the process then gets 503 until entries expire. For an exposed resource, pass a shared store sized for your traffic as `replayStore` and rate limit requests per client or token in front of the resource.

Refusals follow RFC 9449 and RFC 6750: a request without credentials gets both a `Bearer` and a `DPoP` challenge; an invalid token gets `error="invalid_token"` under the scheme presented; a bound token presented as `Bearer`, or a bad proof, gets `DPoP` with `error="invalid_token"` or `error="invalid_dpop_proof"` and the accepted `algs`. Every challenge carries `resource_metadata`.

### Caller authentication facts

`caller.authTime` and `caller.acr` report when and how the user last authenticated, from the token or introspection response that was verified. They are `undefined` when it carries no `auth_time` or `acr`. `caller.amr` is the `amr` claim of the verified token (isis puts it only in ID tokens), `undefined` when absent (access tokens and gate assertions carry none) and an `InvalidTokenError` with reason `malformed` when it is not a list of strings. isis emits only RFC 8176 values: `AMR_PASSWORD` (`pwd`), `AMR_ONE_TIME_PASSWORD` (`otp`), `AMR_PROOF_OF_POSSESSION` (`pop`) and `AMR_MULTI_FACTOR` (`mfa`). Decide on `acr`, treat `amr` as informative and ignore values you do not know.

### Startup without network access

`discover` fetches the discovery document. To build an `Issuer` without any request at construction, pass the metadata yourself:

```ts
import { createIssuer } from '@eleven-am/isis-sdk';

const issuer = createIssuer({
  issuer: 'https://isis.example.com',
  jwksUri: 'https://isis.example.com/.well-known/jwks.json',
  tokenEndpoint: 'https://isis.example.com/oauth2/token',
});
```

`issuer` and `jwksUri` are required. `tokenEndpoint`, `introspectionEndpoint`, `authorizationEndpoint`, `endSessionEndpoint`, `userInfoEndpoint`, `issuerParameter`, `signingAlgorithms`, `tokenEndpointAuthMethods` and `introspectionEndpointAuthMethods` are optional and needed only by the roles that use them: `app` and `service` check for the token endpoint when created, and introspection checks for its endpoint. Without `signingAlgorithms`, and without `algorithms` in the profile, `RS256` alone is accepted. Under a `standard` profile `issuer` may be a bare host rather than a URL.

### Signing keys and outages

Keys are cached for `keyMaxAgeMs` (5 minutes) and refetched at most once per `keyRefetchIntervalMs` (30 seconds) when a token names an unknown key or its signature does not verify. If isis cannot be reached, verification continues with the last fetched keys, but only until `keyExpiryMs` (10 minutes by default) after the last successful fetch. Past that, every verification fails with `KeysUnavailableError` and `refusal()` answers 503. `keyExpiryMs` must not be shorter than `keyMaxAgeMs`.

## Node adapters: `@eleven-am/isis-sdk/node`

```ts
import { createServer } from 'node:http';
import {
  callerOf,
  gateMiddleware,
  resourceMiddleware,
  toNodeHandler,
} from '@eleven-am/isis-sdk/node';

const admit = gateMiddleware(issuer.gate(origin)); // Express/Connect style: (req, res, next)
createServer((request, response) => {
  admit(request, response, () => response.end(callerOf(request)?.subject));
}).listen(8080);

createServer(toNodeHandler(app.backChannelLogout(handle))).listen(8081); // Web handler on node:http
```

`resourceMiddleware(resource, requireScope(...))` is the resource counterpart.

`requireScope(a, b)` needs every scope; `requireAnyScope(a, b)` needs at least one (none listed is never met), and its `insufficient_scope` challenge names only the first scope listed, so list the least-privileged scope first.

## Frameworks

Hono:

```ts
import { Hono } from 'hono';

const web = new Hono();
web.get('/me', (context) =>
  gate.protect((_request, caller) => context.json({ subject: caller.subject }))(context.req.raw),
);
```

Next.js route handler:

```ts
export const GET = gate.protect((_request, caller) => Response.json({ subject: caller.subject }));
```

### Custom framework integration

`resource.authorize(caller, requirements, request)` checks an already verified `Caller` against `requireScope(...)` requirements. It returns a `Refusal` (status and headers to send) or `undefined` when the caller may proceed. `request` is a `Request` or any `{ headers, method, url }`; `url` may be a path. Use it with `resource.verify(request)` and `resource.refusal(failure)` when no adapter fits your framework:

```ts
try {
  const caller = await resource.verify(request);
  const refusal = resource.authorize(caller, [requireScope('things.read')], request);
  if (refusal !== undefined) {
    return send(refusal);
  }
  return handle(caller);
} catch (failure) {
  return send(resource.refusal(failure, request));
}
```

## Errors

Every failure extends `IsisError`: `InvalidTokenError` (with a `reason`), `NoCredentialError`, `KeysUnavailableError`, `IntrospectionUnavailableError`, `OAuthError` (with the OAuth `code`), `StateMismatchError`, `NonceMismatchError`, `IssuerMismatchError`, `InvalidReturnToError`, `InvalidAcrValuesError`, `EndSessionUnavailableError`, `ReplayUnavailableError`, `TargetOutsideResourceError`, `ReservedParameterError`, `UserInfoUnavailableError`, `SubjectMismatchError`. A bad DPoP proof is a `DPoPProofError`, a kind of `InvalidTokenError`, with a `proofReason`. `refusal()` maps them to 401, 403 or 503 responses.

## Testing: `@eleven-am/isis-sdk/testing`

`FakeIssuer` is an in-process issuer for your own tests. It signs assertions, access tokens, ID tokens and logout tokens, serves discovery, JWKS, token and introspection endpoints, and records token requests. `signDPoPProof` and `proofThumbprint` build DPoP proofs and bindings for resource tests; give `fake.accessToken` the `thumbprint` to mint a bound token.

```ts
import { FakeIssuer } from '@eleven-am/isis-sdk/testing';

const fake = await FakeIssuer.create();
const issuer = await fake.connect();
const gate = issuer.gate('https://app.example.com');
const assertion = await fake.assertionFor('https://app.example.com', {
  subject: 'user-1',
  kind: 'user',
  credential: 'session',
  scopes: [],
  groups: [],
  groupsStated: false,
  claims: {},
  person: { email: 'ada@example.com', emailVerified: true },
});
const caller = await gate.verify(
  new Request('https://app.example.com/', { headers: { 'x-isis-assertion': assertion } }),
);
```

For `standard` profiles the fake adds options and minting helpers:

- Options on `FakeIssuer.create`: `signingAlgorithm` (`'ES256'` or `'EdDSA'`), `issuerPath`, `withoutSessionId`, `nullSessionId`, `omitEndSession` and `withoutTokenEndpoint`.
- `fake.sign(type, claims)` signs claims as given; an empty `type` omits the header. `fake.standardClaims(audience, lifetimeSeconds)` returns the registered claims to start from.
- `fake.standardAccessToken`, `fake.standardAssertion` and `fake.standardIDToken` take `{ audience, claims?, type?, lifetimeSeconds? }` and mint tokens with those claims merged over the registered ones.

## Development

    npm run typecheck && npm run lint && npm run format:check
    npm test
    npm run build

### Integration tests

`npm run test:integration` runs the SDK against a real isis, postgres and Envoy. It reuses the Go `itstack` command to seed the stack and drive the browser, so Go must be installed. Bring the stack up as described in `../go/integration/README.md`, then:

    ISIS_SDK_IT_ISSUER=http://localhost:18080 \
    ISIS_SDK_IT_ENVOY_URL=http://127.0.0.1:18443 \
    ISIS_SDK_IT_ADMIN_PASSWORD_FILE=<file with the bootstrap password> \
    ISIS_SDK_IT_TOTP_FILE=totp.txt \
    npm run test:integration

Without `ISIS_SDK_IT_ISSUER` the tests skip. `npm test` never runs them. The suite takes about two minutes because sign-ins wait for the next TOTP window.

Release checklist: run the suite under Bun as well, with the same `ISIS_SDK_IT_*` variables and stack, from this directory:

    bun --bun x vitest run --project integration

Prerequisites: Docker with the isis image pulled, Go 1.26+, Bun, and free ports 18080, 18443, 18090 and 18091. Expect 15 passing tests.

## Streams read tickets

Use `service.streamTicket(resource, streamId, recipient)` with the owning service's existing client authentication, the registered Streams resource, an exact canonical stream ID and an active Isis person ID. The dedicated result provides the ticket value and expiry. Send the ticket to Streams over TLS outside URLs and logs. Use the normal service token method for OAuth Bearer access.

```ts
const service = issuer.service({ clientId, auth: privateKey(signingKey, kid) });
const { value, expiresAt } = await service.streamTicket(
  streamsOrigin,
  'readable/feed',
  recipientId,
);
await sendToReader(value, expiresAt);
```

Await the request and handle its rejection before delivering any ticket. The service uses the
issuer's configured transport and timeout.

## Registered application origins

Call `service.isRegisteredApplicationOrigin(origin, { signal })` to check one canonical browser-serialized origin with isis v0.0.38 or later. The service uses its existing credential and needs the dedicated `isis.application_origins:read` grant for the issuer's built-in resource. A positive result establishes application registration. Access to an application's own data still requires that application's authorization. A refusal or malformed response is an error. The SDK caches the service token and checks the origin with the issuer on each call.
