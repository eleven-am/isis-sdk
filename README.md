# isis-sdk

Client libraries for applications and services that sit behind [isis](https://github.com/eleven-am/isis), the identity provider and access gate. The SDK implements the isis contract and the standards it builds on, so an application never parses tokens or headers by hand.

## Roles

| Role | You are | The SDK gives you |
| --- | --- | --- |
| 1. Application | A web app that signs users in | Authorization code flow with PKCE, ID token verification, refresh, RP-initiated logout, back-channel logout |
| 2. Gate | An app served behind the isis proxy gate | Verification of the signed identity assertion isis forwards, and a `Caller` |
| 3. Calling | A service that calls protected resources | Client-credentials token source, DPoP-aware HTTP client, token exchange |
| 3. Receiving | A protected resource | Bearer verification, optional introspection, RFC 6750 and RFC 9728 challenges |

One `Discover` per process builds an `Issuer`; every role hangs off it. All roles produce the same `Caller` type.

## Languages

| Language | Status | Path |
| --- | --- | --- |
| Go | available | `go/` |
| Rust | planned | |
| TypeScript | available | `ts/` |

## Contract

Supported contract version: see `spec/VERSION`. The conformance vectors in `spec/vectors/` are copied from isis; every language must pass them.

## Standards followed

RFC 6749, 6750, 7636, 7662, 8693, 8707, 8725, 9068, 9207, 9449, 9728; OpenID Connect Core, RP-Initiated Logout, Back-Channel Logout.
