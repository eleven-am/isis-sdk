# Profile vectors v1

Tokens signed by throwaway test keys, verified against `jwks.json` (public keys only). Regenerate from `spec/profiles/generator/` with:

    go run . -out ../v1

The output is byte-identical on every run: the signing keys are test-only material embedded in the generator, and every signature is deterministic.

## Files

- `jwks.json`: JWKS with `rsa-test-1` (RS256), `ec-test-1` (ES256, P-256) and `ed-test-1` (EdDSA, Ed25519).
- `profiles.json`: object from profile name to `{claimSet, algorithms, advertisedAlgorithms, accessTokenTypes, assertionType, assertionHeader, groupsClaim, audience, issuer}`.
  - `claimSet` is `isis` (isis claims, `subject_type` required) or `standard`.
  - `algorithms` is the configured list. It is absent when the profile takes its algorithms from discovery; `advertisedAlgorithms` is then what discovery lists (`discovered`), and when both are absent only `RS256` is accepted (`silent`).
  - `accessTokenTypes` lists the accepted types: media types such as `at+jwt`, or `JWT` meaning the `typ` header is absent, `JWT` or `application/jwt` (case-insensitive). Media types compare case-insensitively with an optional `application/` prefix.
  - `assertionType` and `assertionHeader` are both empty when the profile has no gate assertion.
  - `groupsClaim` is the claim path, one object key per element.
  - `authentik` has an issuer with a trailing slash and accepts both `at+jwt` and `JWT`.
  - `audience` is the expected audience for every surface (the client id for `id`); `issuer` is the expected issuer.
- `positive.json`, `negative.json`: arrays of cases.
- `groups.json`: array of `{name, claimSet, claims, path, expected}`.
- `client-auth.json`: array of client authentication cases.
- `discovery.json`: array of discovery cases.
- `configuration.json`: array of `standard` profile configuration cases.

## Cases

`{name, profile, surface, token, nonce, verifyAt, acrValues, expected}`

- `surface`: `access` (resource token, credential `oauth` for standard), `assertion` (gate header, credential `session`), `id` (sign-in ID token, credential `session`).
- `nonce`: present on `id` cases; the expected nonce of the sign-in. `typ` is not checked on ID tokens. On `id` cases `clientId` and `expires` of the caller are not compared: the sign-in takes the client id from its own configuration and does not retain the expiry.
- `acrValues`: present on some `id` cases; the `acr_values` the sign-in asked for. A token with a claim of the wrong type is `malformed` even when it also fails the requested authentication.
- `verifyAt`: unix seconds used as the clock. Clock leeway is 30 seconds.

### Positive `expected`

    {"caller": {...}, "sessionId": "..."}

`sessionId` appears on `id` cases only, `""` when the token has no `sid`.

`caller`: `subject`, `kind` (`user` | `service`), `credential`, `clientId`, `scopes[]`, `groups[]`, `person` (null or `{email, emailVerified, name, givenName, familyName, picture}`), `service` (null or `{name, slug, ownerId}`), `actor`, `tokenId`, `expires` and `authTime` (unix seconds, 0 when absent), `acr`.

Strings are `""` and lists are `[]` when empty; they are never null or omitted. A user with no person claims has `person: null`. A service has `person: null` and a non-null `service`.

### Negative `expected`

    {"error": "<code>"}

An access token that carries `nonce`, `at_hash` or `c_hash` is `malformed` when every type of the profile is `at+jwt`. A `cnf` claim without a `jkt` is `malformed`. An `scp` list holds its members verbatim and a non-string member is `malformed`. Under `isis` an empty `sid` at sign-in is `malformed`.

Codes: `disallowed_alg`, `wrong_typ`, `bad_signature`, `wrong_aud`, `wrong_iss`, `expired`, `not_yet_valid`, `malformed`.

## Groups

`expected` is `{"groups": [...]}` (a missing claim yields `[]`; under `standard` a single string yields a one-item list and is not split) or `{"error": "malformed"}` (a non-object before the end of the path, or a final value that is not an array of strings).

## Client authentication

`{name, claimSet, tokenEndpointAuthMethods, introspectionEndpointAuthMethods, endpoint, expected}`. The two method lists are what discovery advertises and may be absent. `endpoint` is `token` or `introspection`; `expected` is the method the SDK uses with a client secret, `client_secret_basic` or `client_secret_post`.

## Discovery

`{name, claimSet, issuer, openidStatus, oauthStatus, documentIssuer, requests, outcome, signIn}`. The statuses are what the two well-known documents answer and `documentIssuer` is the `issuer` in the served document. `requests` lists the URLs the SDK fetches, in order. `outcome` is `discovered`, `issuer_mismatch` or `failed`; `signIn` says whether the discovered issuer accepts sign-in.

## Configuration

`{name, accessTokenTypes, outcome}`. `outcome` is `accepted` or `refused`: whether a `standard` profile can be built with that list of access token types.
