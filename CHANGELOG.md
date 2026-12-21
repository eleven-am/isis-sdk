# Changelog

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
