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

All roles produce the same `Caller`: `subject`, `kind` (`user` or `service`), `credential`, `scopes`, `groups`, and `person` or `service` details.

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
const tokens = await app.refresh(signedIn.tokens.refreshToken!);
const signOut = app.signOutUrl(signedIn.idToken, 'https://app.example.com/signed-out', 'state');
const endSessions = app.backChannelLogout((notice) => revoke(notice.sessionId, notice.subject));
```

`examples/app.ts` is a complete server.

## Role 2: gate

An application served behind the isis proxy gate receives a signed identity assertion from the proxy. `issuer.gate(publicOrigin)` verifies it.

```ts
const gate = issuer.gate('https://app.example.com');
const handler = gate.protect((request, caller) => Response.json({ subject: caller.subject }));
```

`gate.verify(headers)` returns the `Caller` or throws; `gate.refusal(failure)` gives the status and headers to send.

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

`service.fetch(resource, ...scopes)` returns a function with the `fetch` signature, with these rules:

- `http://` resources are refused unless `allowInsecureRequests` was set on `discover`, because RFC 6750 requires TLS.
- Redirects are not followed: the `3xx` response is returned to the caller, so credentials never go to another host.
- Calls use the `fetch` you passed to `discover` and its `timeoutMs` (10 seconds by default); pass an `AbortSignal` in `init` to set a timeout of your own.

A protected resource verifies bearer tokens locally, or by introspection when configured, and answers with RFC 6750 and RFC 9728 challenges.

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

DPoP-bound tokens are refused by resources that do not implement sender constraint.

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

`resource.authorize(caller, requirements)` checks an already verified `Caller` against `requireScope(...)` requirements. It returns a `Refusal` (status and headers to send) or `undefined` when the caller may proceed. Use it with `resource.verify(headers)` and `resource.refusal(failure)` when no adapter fits your framework:

```ts
try {
  const caller = await resource.verify(request.headers);
  const refusal = resource.authorize(caller, [requireScope('things.read')]);
  if (refusal !== undefined) {
    return send(refusal);
  }
  return handle(caller);
} catch (failure) {
  return send(resource.refusal(failure));
}
```

## Errors

Every failure extends `IsisError`: `InvalidTokenError` (with a `reason`), `NoCredentialError`, `KeysUnavailableError`, `IntrospectionUnavailableError`, `OAuthError` (with the OAuth `code`), `StateMismatchError`, `NonceMismatchError`, `IssuerMismatchError`, `InvalidReturnToError`. `refusal()` maps them to 401, 403 or 503 responses.

## Testing: `@eleven-am/isis-sdk/testing`

`FakeIssuer` is an in-process issuer for your own tests. It signs assertions, access tokens and logout tokens, serves discovery, JWKS, token and introspection endpoints, and records token requests.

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
  person: { email: 'ada@example.com', emailVerified: true },
});
const caller = await gate.verify({ 'x-isis-assertion': assertion });
```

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
