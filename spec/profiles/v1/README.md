# Profile vectors v1

Tokens signed by throwaway test keys, verified against `jwks.json` (public keys only). Regenerate from `go/` with:

    go run ./internal/cmd/profilevectors -out ../spec/profiles/v1

The output is byte-identical on every run: the signing keys are test-only material embedded in the generator, and every signature is deterministic.

## Files

- `jwks.json`: JWKS with `rsa-test-1` (RS256), `ec-test-1` (ES256, P-256) and `ed-test-1` (EdDSA, Ed25519).
- `profiles.json`: object from profile name to `{claimSet, algorithms, accessTokenType, assertionType, assertionHeader, groupsClaim, audience, issuer}`.
  - `claimSet` is `isis` (isis claims, `subject_type` required) or `standard`.
  - `accessTokenType` is a media type such as `at+jwt`, or `JWT` meaning the `typ` header is absent, `JWT` or `application/jwt` (case-insensitive). Media types compare case-insensitively with an optional `application/` prefix.
  - `assertionType` and `assertionHeader` are both empty when the profile has no gate assertion.
  - `groupsClaim` is the claim path, one object key per element.
  - `audience` is the expected audience for every surface (the client id for `id`); `issuer` is the expected issuer.
- `positive.json`, `negative.json`: arrays of cases.
- `groups.json`: array of `{name, claims, path, expected}`.

## Cases

`{name, profile, surface, token, nonce, verifyAt, expected}`

- `surface`: `access` (resource token, credential `oauth` for standard), `assertion` (gate header, credential `session`), `id` (sign-in ID token, credential `session`).
- `nonce`: present on `id` cases; the expected nonce of the sign-in. `typ` is not checked on ID tokens. On `id` cases `clientId` and `expires` of the caller are not compared: the sign-in takes the client id from its own configuration and does not retain the expiry.
- `verifyAt`: unix seconds used as the clock. Clock leeway is 30 seconds.

### Positive `expected`

    {"caller": {...}, "sessionId": "..."}

`sessionId` appears on `id` cases only, `""` when the token has no `sid`.

`caller`: `subject`, `kind` (`user` | `service`), `credential`, `clientId`, `scopes[]`, `groups[]`, `person` (null or `{email, emailVerified, name, givenName, familyName, picture}`), `service` (null or `{name, slug, ownerId}`), `actor`, `tokenId`, `expires` and `authTime` (unix seconds, 0 when absent), `acr`.

Strings are `""` and lists are `[]` when empty; they are never null or omitted. A user with no person claims has `person: null`. A service has `person: null` and a non-null `service`.

### Negative `expected`

    {"error": "<code>"}

An access token that carries `nonce`, `at_hash` or `c_hash` is `malformed`. An `scp` list holds its members verbatim and a non-string member is `malformed`. Under `isis` an empty `sid` at sign-in is `malformed`.

Codes: `disallowed_alg`, `wrong_typ`, `bad_signature`, `wrong_aud`, `wrong_iss`, `expired`, `not_yet_valid`, `malformed`.

## Groups

`expected` is `{"groups": [...]}` (a missing claim yields `[]`) or `{"error": "malformed"}` (a non-object before the end of the path, or a final value that is not an array of strings).
