# isis-sdk for Python

Verify what [isis](https://github.com/eleven-am/isis), the identity provider and access gate, sends to your Python service. It implements the gate role (the signed assertion the isis proxy forwards in `X-Isis-Assertion`) and the resource role (isis `at+jwt` access tokens sent as `Authorization: Bearer`). Both return the same `Caller`.

It follows the Go, Rust and TypeScript SDKs rule for rule and passes the same conformance vectors in `spec/`. Python 3.11 to 3.15. The only runtime dependencies are PyJWT 2.15.0 or newer (below 3) and cryptography 50.0.0 or newer; the suite runs on both those lowest versions and the current ones.

```
pip install isis-sdk
```

## Start

Create one issuer per process. `Issuer.discover` fetches the discovery document once; `Issuer(metadata)` builds one from known metadata with no network request. The issuer keeps one signing-key cache and one replay store for everything built from it.

```python
from isis_sdk import IncomingRequest, Issuer, status_for, IsisError

issuer = Issuer.discover("https://auth.example.com")
gate = issuer.gate("https://app.example.com")


def handle(method: str, target: str, headers: dict[str, str]):
    try:
        caller = gate.verify(IncomingRequest(method, target, headers))
    except IsisError as error:
        return status_for(error), error.reason
    return 200, caller.subject
```

`issuer.ready()` loads the keys at startup so a misconfiguration fails then and not on the first request. The sync classes (`Issuer`, `Gate`, `Resource`) block while they fetch keys. For asyncio use `isis_sdk.aio`, which has the same API with `await`:

```python
from isis_sdk.aio import AsyncIssuer

issuer = await AsyncIssuer.discover("https://auth.example.com")
caller = await issuer.gate("https://app.example.com").verify(request)
```

The async classes run only the rare key download in a worker thread. Verification itself is CPU-bound and cheap, and concurrent requests that need keys share one download, so a burst of unknown key ids causes no stampede.

`IncomingRequest` has three fields: the exact `method`, the request `target` as received (percent-encoded and never decoded; a path with an optional query, or an absolute URL whose scheme and authority are ignored) and `headers`, a mapping or an iterable of `(name, value)` pairs. Names are case-insensitive and the first value wins.

## Role: an app behind the gate

`issuer.gate(audience)` takes the public origin of your app. `gate.verify(request)` requires a signed assertion and checks:

- the signature, the type `isis-assertion+jwt`, the issuer, the audience, expiry and not-before, with the clock leeway;
- `htm` equal to the request method, and `htu` equal to the public URL of the request with query and fragment ignored, both normalised;
- a non-empty `jti`, accepted once (see Replay).

`gate.verify_optional(request)` is for paths where signing in is optional. An absent or empty assertion is anonymous and returns `None`. A present assertion is verified exactly as `verify` does, so an invalid one is refused, never downgraded. A non-empty identity header (`x-isis-user-id` and the rest of the closed list in `spec/vectors/v1/anonymous.json`) without an assertion is refused as malformed.

## Role: a protected resource

```python
resource = issuer.resource("https://api.example.com/mcp")
caller = resource.verify(request)  # reads Authorization
caller = resource.verify_authorization("Bearer ey...")
```

It checks the signature, the type `at+jwt`, the issuer, the audience (the resource URI, or `audience=` when you pass one), expiry and leeway. A token with no `credential` claim gets `Credential.OAUTH`. A `DPoP` authorization header or a token with `cnf.jkt` is refused, because DPoP is not supported yet (see below). There is no binding or replay check on access tokens.

## The caller

`Caller` is a frozen dataclass built only from a token that passed every check.

| Field | Meaning |
| --- | --- |
| `subject` | `sub`, never empty |
| `kind` | `SubjectKind.USER` or `SubjectKind.SERVICE` |
| `credential` | `Credential.SESSION`, `USER_KEY` or `OAUTH` |
| `client_id` | OAuth client, or empty |
| `scopes` | the `scope` claim split on whitespace, kept verbatim |
| `groups`, `groups_stated` | group names, and whether the token carried a `groups` claim at all |
| `person` | `Person` (email, `email_verified`, name, given and family name, picture) for users, `None` when all are empty |
| `service` | `Service` (name, slug, `owner_id`) for service accounts |
| `actor` | `act.sub`, or empty |
| `token_id`, `expires` | `jti` and `exp` |
| `credential_expires`, `auth_time` | datetimes, or `None` |
| `acr`, `amr` | authentication context and methods |
| `claims` | the token payload as received; not compared |

`caller.has_scope(name)` and `caller.has_group(name)` test membership. Scopes such as `ai:budget:25` are returned as they are; the SDK never interprets them, so budget enforcement stays in your service.

## Errors

Every error is an `IsisError` with a stable `reason` and a `status`. `status_for(error)` returns the error's status: 503 for `KeysUnavailableError` and `ReplayUnavailableError`, 500 for `ConfigurationError`, 401 for every other error. You catch them; you never construct them.

| Error | Reason | Status |
| --- | --- | --- |
| `NoCredentialError` | `no_credential` | 401 |
| `InvalidTokenError` | `invalid_token`, `replayed`, `wrong_htm`, `wrong_htu`, `unsupported_scheme` | 401 |
| `MalformedError`, `DisallowedAlgorithmError` | `malformed`, `disallowed_alg` | 401 |
| `WrongTypeError`, `ExpiredError`, `NotYetValidError`, `AudienceError` | `wrong_typ`, `expired`, `not_yet_valid`, `wrong_aud` | 401 |
| `TokenIssuerError` | `wrong_iss` | 401 |
| `SignatureError` | `unknown_kid`, `bad_signature` | 401 |
| `SenderConstrainedError` | `sender_constrained` | 401 |
| `KeysUnavailableError` | `keys_unavailable` | 503 |
| `ReplayUnavailableError` | `replay_unavailable` | 503 |
| `DiscoveryError`, `IssuerMismatchError` | `discovery`, `wrong_iss` | 401 |
| `ConfigurationError` | `configuration` | 500 |

Everything that refuses a token is an `InvalidTokenError` except `NoCredentialError`. `DiscoveryError` and `ConfigurationError` come from building an issuer, not from verifying a request, except a synchronous issuer whose replay store has a `remember` that is not `async def` but returns an awaitable, which raises `ConfigurationError` (status 500) at verify; treat them as a failed start. `IssuerMismatchError` is raised when the discovery document names another issuer.

## Signing keys, outage and leeway

`IssuerOptions` holds the settings. Keys are cached and reloaded after `key_max_age` (5 minutes). An unknown key id triggers one reload, at most one per `key_refetch_interval` (30 seconds). During an isis outage verification continues on the last fetched keys for `key_expiry` (10 minutes) after the last successful fetch, then fails closed with `KeysUnavailableError`. `leeway` defaults to 30 seconds; values outside 0 to 30 seconds are a `ConfigurationError`. `clock` and `fetcher` can be replaced, which is how the tests run without a network. Without `allow_insecure_requests`, the issuer and its endpoints must use https.

## Replay

The gate accepts each assertion once, keyed by issuer and `jti` and remembered until its `exp` plus the leeway. By default every issuer in the process shares one in-memory store of 65,536 entries. At capacity, or when a store fails, the request is refused with `ReplayUnavailableError` (503); the store fails closed.

**With several workers or processes the default store is not enough.** An assertion lives 60 seconds and could be replayed once against another worker that has not seen it. Pass a shared store in `IssuerOptions(replay_store=...)`. A store has one method that must check and record atomically and return `False` when the key is already held:

```python
class ReplayStore(Protocol):
    def remember(self, key: str, expires_at: datetime) -> bool: ...
```

`AsyncReplayStore` is the same with `async def`. The sync `Issuer` raises `ConfigurationError` for a store whose `remember` returns an awaitable, and `AsyncIssuer` accepts either. A Redis store is one command, `SET key 1 NX PXAT <milliseconds>`:

```python
class RedisReplayStore:
    def __init__(self, client):  # redis.asyncio.Redis
        self._client = client

    async def remember(self, key: str, expires_at: datetime) -> bool:
        stored = await self._client.set(key, 1, nx=True, pxat=int(expires_at.timestamp() * 1000))
        return bool(stored)
```

Size the store for peak traffic: with a 60-second assertion and 30 seconds of leeway, about 730 new requests a second held for 90 seconds fill 65,536 entries.

## LiteLLM

`examples/litellm_auth.py` is a `custom_auth` hook for LiteLLM behind the isis gate. It builds an `AsyncGate` from `ISIS_ISSUER` and `ISIS_PUBLIC_ORIGIN`, verifies the request, and returns `UserAPIKeyAuth` with `user_id` set to the subject and the scopes, groups, kind, credential and owner id in `metadata`. A verification error becomes a `ProxyException` with the code from `status_for`. The first request discovers the issuer; requests that arrive meanwhile share that attempt's outcome. A discovery failure or a missing variable answers 503 (never 401) to all of them, and the next request after the attempt tries again. **With several LiteLLM workers, give the hook a shared replay store** (the Redis recipe under Replay, passed in `IssuerOptions(replay_store=...)` to `AsyncIssuer.discover` in the example), or one assertion can be replayed once against each worker. The request maps to the SDK as:

```python
IncomingRequest(
    method=request.method,
    target=(request.scope.get("raw_path") or request.url.path.encode()).decode("latin-1"),
    headers=request.headers.items(),
)
```

## Testing your app

`isis_sdk.testing.FakeIssuer` is an in-memory issuer: it serves discovery and keys through a fetcher, rotates keys, can simulate an outage, and mints tokens, so your tests need no hand-written JWTs.

```python
from isis_sdk import Caller, Credential, Issuer, SubjectKind
from isis_sdk.testing import FakeIssuer

fake = FakeIssuer()
gate = Issuer(fake.metadata(), fake.options()).gate("https://app.example.com")
caller = Caller(subject="user-1", kind=SubjectKind.USER, credential=Credential.SESSION)
assertion = fake.assertion_bound_to(
    "https://app.example.com", caller, "GET", "https://app.example.com/library"
)
```

`assertion_for(audience, caller)` binds to `GET {audience}/`. `access_token(resource, caller, AccessTokenOptions(...))` (both from `isis_sdk.testing`) mints an `at+jwt`; the options carry its lifetime, `thumbprint`, `auth_time`, `acr` and `amr`. `fail_jwks(status)` makes key downloads answer `status`, `go_offline()` makes them raise `OSError` as an unreachable isis does, and `restore_jwks()` restores them. `auth_time` must be timezone-aware; a naive datetime raises `ValueError`. `sign(typ, claims)` signs arbitrary claims for negative tests. `jwks_fetches` counts key requests.

## Differences from Go

The rules are the same; these are the places where Python behaves differently on purpose.

- An `exp` or `auth_time` after the year 9999 is refused as malformed. Go accepts times up to 2^62 seconds, but Python's `datetime` cannot hold them, so the SDK fails closed instead of clamping. isis never mints such values.
- Times are timezone-aware `datetime` objects, UTC. `FakeIssuer` refuses a naive `auth_time`.
- The gate options of the other SDKs are not available yet (see below).
- `ConfigurationError` has status 500. Go has no such status; it cannot meet that case while serving a request.
- Key-set member names are matched exactly. Go also matches the top-level `keys` member case-insensitively (`{"Keys": [...]}` is accepted there); inside a key, both are case-sensitive.
- A key that carries a private member (`d`, or `priv` on an AKP key) refuses the key set. Go accepts a complete, consistent private key.
- An `x5u` is checked for the failures of Go's `url.Parse` that the SDK knows (a control character before the fragment, a malformed percent escape, a colon with no scheme before it, a bad port or an unclosed bracket); a scheme-less `x5u` is accepted, and so is a host with any percent escape (such as `%2F` or `%41`) or any other invalid character, which Go refuses.
- A gate audience is checked with the same `url.Parse` rules as an `x5u`, so it is refused where Go's `url.Parse` fails outside the host; Go's gate ignores that error and builds anyway. A non-ASCII host, a zone, userinfo or an empty host (`https://:8443`) is also refused, and a host with characters Go refuses (`https://a b/`, `https://[foo]/p`) is accepted.
- Invalid UTF-8 anywhere in a key-set or discovery body refuses it, even inside a string or after the first JSON value; Go accepts such a body. isis never produces one.
- A key-set or discovery body over the 1 MiB limit is refused even when its first JSON value ends inside the first MiB; Go reads that value from a limited reader and accepts it.
- A key-set document that repeats its top-level `keys` member is read with the last one, as Python's JSON parser does; Go refuses such a document when the earlier copy is invalid. isis never publishes one.
- An RSA key whose numbers Go holds but `cryptography` rejects (for example an even exponent) and an AKP (ML-DSA) key are held as candidates that never verify; the set is not refused.

## Not supported yet

- Gate options of the other SDKs: `public_path_prefix`, `trusted_proxies` and `session_origins`. The gate expects to sit directly behind the isis proxy and to see the public path.
- The application role (sign-in, PKCE, refresh, logout), the calling role (client credentials, DPoP client, token exchange), DPoP verification, introspection, back-channel logout and the account-deletions feed.
- Standard (non-isis) profiles. This package verifies isis tokens only.

## Licence

GPL-3.0-only. See `LICENSE`.

## Streams read tickets

Use `issuer.service(client_id, ClientSecret(secret)).stream_ticket(resource, stream_id, recipient)` with the owning service's existing client authentication, the registered Streams resource, an exact canonical stream ID and an active Isis person ID. The dedicated result provides `IssuedStreamTicket.value` and `IssuedStreamTicket.expires_at`. Send the ticket to Streams over TLS outside URLs and logs. Use the normal service token method for OAuth Bearer access.

The async issuer exposes the same service constructor with an awaitable `stream_ticket`. A registered key can be used via the `PrivateKey(key, kid)` option in place of a shared secret.

```python
service = issuer.service(client_id, PrivateKey(signing_key, kid))
ticket = service.stream_ticket(streams_origin, "readable/feed", recipient_id)
send_to_reader(ticket.value, ticket.expires_at)
```

Handle `IsisError` before delivering a ticket. The default HTTP transport uses a bounded timeout.
Cancelling the async request closes the default transport socket, and the same timeout bounds connection setup. Isis can still record a request that reached it before cancellation. For a custom async transport, supply an `AsyncPostForm` that respects cancellation.

## Registered application origins

Call `service.is_registered_application_origin(origin)` (await it on the async service client) to check one canonical browser-serialized origin with isis v0.0.38 or later. The service uses its existing credential and needs the dedicated `isis.application_origins:read` grant for the issuer's built-in resource. A positive result establishes application registration. Access to an application's own data still requires that application's authorization. A refusal or malformed response is an error. The SDK caches the service token and checks the origin with the issuer on each call.
