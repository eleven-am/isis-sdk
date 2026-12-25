# Profile vectors v1

Tokens signed by throwaway test keys, verified against `jwks.json` (public keys only). Regenerate from `spec/profiles/generator/` with:

    go run . -out ../v1

The output is byte-identical on every run: the signing keys are test-only material embedded in the generator, and every signature is deterministic.

## Files

- `jwks.json`: JWKS with `rsa-test-1` (RS256), `ec-test-1` (ES256, P-256) and `ed-test-1` (EdDSA, Ed25519).
- `profiles.json`: object from profile name to `{claimSet, algorithms, advertisedAlgorithms, accessTokenTypes, assertionType, assertionHeader, groupsClaim, audience, issuer, clientAssertionAudience}`.
  - `claimSet` is `isis` (isis claims, `subject_type` required) or `standard`.
  - `algorithms` is the configured list. It is absent when the profile takes its algorithms from discovery; `advertisedAlgorithms` is then what discovery lists (`discovered`), and when both are absent only `RS256` is accepted (`silent`).
  - `accessTokenTypes` lists the accepted types: media types such as `at+jwt`, or `JWT` meaning the `typ` header is absent, `JWT` or `application/jwt` (case-insensitive). Media types compare case-insensitively with an optional `application/` prefix.
  - `assertionType` and `assertionHeader` are both empty when the profile has no gate assertion.
  - `groupsClaim` is the claim path, one object key per element.
  - `clientAssertionAudience` is `issuer` or `endpoint`; `endpoint` is allowed only for `standard`.
  - `okta` sets `clientAssertionAudience` to `endpoint`.
  - `authentik` has an issuer with a trailing slash and accepts both `at+jwt` and `JWT`.
  - `audience` is the expected audience for every surface (the client id for `id`); `issuer` is the expected issuer.
- `positive.json`, `negative.json`: arrays of cases.
- `groups.json`: array of `{name, claimSet, claims, path, expected}`.
- `client-auth.json`: array of client authentication cases.
- `discovery.json`: array of discovery cases.
- `configuration.json`: array of `standard` profile configuration cases.
- `authorization.json`: sign-in and sign-out URL cases.
- `token-response.json`: token response `token_type` cases.
- `token-request.json`: client credentials and token exchange form cases.
- `refresh.json`: refreshed ID token cases.
- `challenges.json`: `insufficient_scope` cases.
- `logout.json`: back-channel logout token cases.
- `userinfo.json`: UserInfo cases.

Unless a file says otherwise, the issuer is `https://idp.example.test` with `token_endpoint` `/token` and `introspection_endpoint` `/introspect`.

## Cases

`{name, profile, surface, token, nonce, verifyAt, acrValues, expected}`

- `surface`: `access` (resource token, credential `oauth` for standard), `assertion` (gate header, credential `session`), `id` (sign-in ID token, credential `session`).
- `nonce`: present on `id` cases; the expected nonce of the sign-in. `typ` is not checked on ID tokens. On `id` cases `clientId` and `expires` of the caller are not compared: the sign-in takes the client id from its own configuration and does not retain the expiry.
- `acrValues`: present on some `id` cases; the `acr_values` the sign-in asked for. A token with a claim of the wrong type is `malformed` even when it also fails the requested authentication.
- `verifyAt`: unix seconds used as the clock. Clock leeway is 30 seconds.

### Positive `expected`

    {"caller": {...}, "sessionId": "..."}

`sessionId` appears on `id` cases only, `""` when the token has no `sid`.

`caller`: `subject`, `kind` (`user` | `service`), `credential`, `clientId`, `scopes[]`, `groups[]`, `groupsStated`, `person` (null or `{email, emailVerified, name, givenName, familyName, picture}`), `service` (null or `{name, slug, ownerId}`), `actor`, `tokenId`, `expires` and `authTime` (unix seconds, 0 when absent), `acr`, `amr` (a list of strings, absent when the token has none).

Strings are `""` and lists are `[]` when empty; they are never null or omitted. A user with no person claims has `person: null`. A service has `person: null` and a non-null `service`.

`groupsStated` is `true` when the claim at the profile's `groupsClaim` path is present and not `null`, including `[]` and, under `standard`, a single string.

### Negative `expected`

    {"error": "<code>"}

An ID token with more than one audience needs `azp`, and a present `azp` must equal the client id (`wrong_aud`). An ID token without `iat` or a non-empty `sub` is `malformed`. A `null` `azp` or `at_hash` counts as absent; an `at_hash` that does not match the access token is `malformed`. The signature is checked before `azp` and `at_hash`.

An access token that carries `nonce`, `at_hash` or `c_hash` is `malformed` when every type of the profile is `at+jwt`. A `cnf` claim without a `jkt` is `malformed`. An `scp` list holds its members verbatim and a non-string member is `malformed`. Under `isis` an empty `sid` at sign-in is `malformed`.

Codes: `disallowed_alg`, `wrong_typ`, `bad_signature`, `wrong_aud`, `wrong_iss`, `expired`, `not_yet_valid`, `malformed`.

## Groups

`expected` is `{"groups": [...], "stated": bool}` (a missing claim yields `[]`; under `standard` a single string yields a one-item list and is not split) or `{"error": "malformed"}` (a non-object before the end of the path, or a final value that is not an array of strings).

## Client authentication

`{name, claimSet, tokenEndpointAuthMethods, introspectionEndpointAuthMethods, endpoint, expected}`. The two method lists are what discovery advertises and may be absent. `endpoint` is `token` or `introspection`; `expected` is the method the SDK uses with a client secret, `client_secret_basic` or `client_secret_post`.

Cases with `expected` `private_key_jwt` authenticate with a signing key: `clientAssertionAudience` (`issuer`, `endpoint` or absent) is the `standard` setting and `expectedAudience` is the exact `aud` of the client assertion. `isis` takes no setting and always uses the issuer.

## Discovery

`{name, claimSet, issuer, openidStatus, oauthStatus, documentIssuer, requests, outcome, signIn}`. The statuses are what the two well-known documents answer and `documentIssuer` is the `issuer` in the served document. `requests` lists the URLs the SDK fetches, in order. `outcome` is `discovered`, `issuer_mismatch` or `failed`; `signIn` says whether the discovered issuer accepts sign-in.

## Configuration

`{name, accessTokenTypes, outcome}`. `outcome` is `accepted` or `refused`: whether a `standard` profile can be built with that list of access token types.

## Authorization

`{name, claimSet, authorizationEndpoint, endSessionEndpoint, parameters, signOut, expected}`. The client id is `web` and the redirect URL is `https://app.example.test/callback`. `parameters` are the extra authorization parameters of the sign-in; `signOut` is `{idToken, postLogoutRedirect, state}`.

`expected` is `{"authorizationQuery": {...}, "endSessionQuery": {...}}` or `{"error": "reserved_parameter"}`. Every listed name must appear in the URL exactly once with that value, and no name may appear twice; other SDK parameters (`scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`) are not listed. A refused sign-in sets no cookie.

Reserved names, compared exactly: `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`, `acr_values`, `request`, `request_uri`, `response_mode`. An empty name is refused too.

## Token response

`{name, tokenType, expected}`: a 200 token response carrying an access token and this `token_type` (the member is absent when `tokenType` is absent). `expected` is `accepted` or `invalid_response`; on accepted cases `normalised` is the token type the SDK returns, `Bearer` or `DPoP`.

## Token request

`{name, claimSet, grant, resource, scopes, omitResource, tokenParameters, expected}`. `grant` is `client_credentials` or `token_exchange` (the subject token is `subject-token-1`). `resource` is the URI the caller asks for and may be empty. `expected` is `{"form": {...}}`, the whole request form apart from `client_id`, `client_secret` and the client assertion fields, or `{"error": "configuration_error"}`, a service that cannot be built.

Token parameter names that are refused, compared exactly: `grant_type`, `client_id`, `client_secret`, `client_assertion`, `client_assertion_type`, `scope`, `resource`, `code`, `code_verifier`, `redirect_uri`, `refresh_token`, `subject_token`, `subject_token_type`, `requested_token_type`, `actor_token`, `actor_token_type`, and the empty name. `isis` refuses `omitResource` and `tokenParameters`.

## Refresh

`{name, profile, expectedSubject, idToken, accessToken, verifyAt, expected}`: `expectedSubject` is the subject of the sign-in being refreshed. The refresh response carries `idToken` when present, and `accessToken` when the case depends on it (any value otherwise). The client id is the profile's `audience`. `expected` is `accepted`, a refresh whose result exposes no ID token, or a negative code; an ID token whose `sub` differs from `expectedSubject` is refused as `subject_mismatch`.

## Challenges

`{name, requirements, granted, expected: {status, scope}}`. `requirements` is the list of required scope sets, checked in order; `granted` is the scopes of a verified token. `status` is `200` with an empty `scope`, or `403` with the `scope` of the `insufficient_scope` challenge: the whole of the first requirement that fails.

## Logout

`{name, profile, token, verifyAt, expected}`: a logout token posted to the back-channel endpoint of the client whose id is the profile's `audience`. `expected` is `accepted` or a negative code.

## UserInfo

`{name, profile, expectedSubject, status, contentType, wwwAuthenticate, body, expected}`: the response of the UserInfo endpoint to the access token. `expected` is `{subject, person, groups, groupsStated}`, where an absent `person` means none, or `{error}`: `subject_mismatch`, `invalid_response` or `invalid_token`.
