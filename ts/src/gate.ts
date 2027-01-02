import type { Caller, Claims } from './caller.js';
import { callerFromClaims } from './caller.js';
import { withGateConfirmation } from './gateconfirmation.js';
import { protectRequests } from './admission.js';
import type { Admitting, CallerHandler } from './admission.js';
import {
  CrossOriginError,
  InvalidTokenError,
  KeysUnavailableError,
  NoCredentialError,
  ReplayUnavailableError,
  UntrustedSourceError,
} from './errors.js';
import type { GateChecks } from './gatechecks.js';
import { headerNamed, readHeader, requestPath, statusRefusal, varyOnCredentials } from './http.js';
import type { HeaderSource, Refusal, ResourceRequest } from './http.js';
import type { TypedVerifier } from './jwt.js';
import type { Profile } from './profile.js';
import { rememberOnce } from './replay.js';
import type { ReplayStore } from './replay.js';
import { mountedPath, normalizedTarget } from './target.js';

export type GateHandler = CallerHandler;

/** A handler that serves signed-in and anonymous callers; `caller` is undefined when anonymous. */
export type OptionalGateHandler = (
  request: Request,
  caller: Caller | undefined,
) => Response | Promise<Response>;

/**
 * The closed list of headers the gate sends with a verified caller (the `identity_header_names` of
 * the `anonymous.json` vector). Other `x-isis-*` headers, such as the `x-isis-vary` hint, are not
 * identity.
 */
const IDENTITY_HEADERS: ReadonlySet<string> = new Set([
  'x-isis-subject-type',
  'x-isis-user-id',
  'x-isis-user-email',
  'x-isis-user-name',
  'x-isis-user-given-name',
  'x-isis-user-family-name',
  'x-isis-groups',
  'x-isis-service-id',
  'x-isis-service-name',
  'x-isis-service-slug',
  'x-isis-service-owner-id',
  'x-isis-credential',
  'x-isis-client-id',
  'x-isis-scopes',
  'x-isis-credential-expires',
  'x-isis-assertion',
]);

/** What a gate needs, besides the assertion verifier, to bind and remember assertions. */
export interface GateBinding {
  /** The application's public origin; undefined when the audience is not a URL. */
  readonly origin: string | undefined;
  readonly issuer: string;
  readonly replays: ReplayStore;
}

const verifiedApprovalCallers = new WeakSet<Caller>();

/** Tests whether the Isis gate authenticated this exact caller object. */
export function isVerifiedApprovalCaller(caller: Caller): boolean {
  return verifiedApprovalCallers.has(caller);
}

export class Gate {
  readonly #verifier: TypedVerifier;
  readonly #profile: Profile;
  readonly #header: string;
  readonly #checks: GateChecks;
  readonly #binding: GateBinding;

  constructor(
    verifier: TypedVerifier,
    profile: Profile,
    header: string,
    checks: GateChecks,
    binding: GateBinding,
  ) {
    this.#verifier = verifier;
    this.#profile = profile;
    this.#header = header;
    this.#checks = checks;
    this.#binding = binding;
  }

  /**
   * Returns the caller the request's assertion describes. With `trustedProxies` it first refuses
   * a `peer` (the connection's remote address) outside the listed prefixes with
   * `UntrustedSourceError`; with `sessionOrigins` it refuses a session caller whose `Origin`
   * header is not allowed with `CrossOriginError`.
   *
   * An isis assertion requires a nonempty `jti` and both `htm` and `htu`.
   * Verify a full request with its method and URL. The verifier restores any
   * configured path prefix and ignores query and fragment. Headers alone are
   * insufficient. Each assertion is accepted once and remembered until
   * its `exp` plus the clock leeway has passed, while the verifier accepts it: a second
   * presentation fails with `InvalidTokenError`, and a replay store that cannot record it with
   * `ReplayUnavailableError`. Assertions of a standard profile are neither bound nor remembered:
   * the gate in front of the application owns their lifetime.
   */
  async verify(source: HeaderSource | ResourceRequest, peer?: string): Promise<Caller> {
    this.#checks.checkPeer(peer);
    const assertion = readHeader(headerSourceOf(source), this.#header);
    if (assertion === undefined || assertion === '') {
      throw new NoCredentialError();
    }
    return this.#verifyAssertion(assertion, source);
  }

  /**
   * `verify` for a path where signing in is optional. A request whose assertion header is absent
   * or empty is anonymous and resolves to `undefined`. A request with an assertion resolves or
   * rejects exactly as `verify` does, so an invalid, expired, replayed or mis-bound assertion is
   * never anonymous. A request with no assertion but a non-empty identity header (the closed list
   * in the `anonymous.json` vector; the `x-isis-vary` hint is not one) is refused with
   * `InvalidTokenError` (`malformed`), because the gate would have sent the assertion with them.
   * `trustedProxies` is checked first, so an untrusted `peer` gets `UntrustedSourceError` even when
   * the request is anonymous.
   */
  async verifyOptional(
    source: HeaderSource | ResourceRequest,
    peer?: string,
  ): Promise<Caller | undefined> {
    this.#checks.checkPeer(peer);
    const headers = headerSourceOf(source);
    const assertion = readHeader(headers, this.#header);
    if (assertion !== undefined && assertion !== '') {
      return this.#verifyAssertion(assertion, source);
    }
    const identity = headerNamed(headers, IDENTITY_HEADERS);
    if (identity !== undefined) {
      throw new InvalidTokenError('malformed', `${identity} without an assertion`);
    }
    return undefined;
  }

  async #verifyAssertion(
    assertion: string,
    source: HeaderSource | ResourceRequest,
  ): Promise<Caller> {
    const claims = await this.#verifier.verify(assertion);
    if (this.#profile.name === 'isis') {
      this.#checkBinding(claims, source);
      await this.#rememberAssertion(claims);
    }
    const caller = callerFromClaims(claims, this.#profile, this.#profile.gateCredential);
    this.#checks.checkOrigin(headerSourceOf(source), caller);
    if (this.#profile.name !== 'isis') return caller;
    const confirmedCaller = withGateConfirmation(caller, claims);
    verifiedApprovalCallers.add(confirmedCaller);
    return confirmedCaller;
  }

  #checkBinding(claims: Claims, source: HeaderSource | ResourceRequest): void {
    const { htm, htu } = claims;
    if (typeof htm !== 'string' || htm === '' || typeof htu !== 'string') {
      throw new InvalidTokenError('malformed', 'the assertion needs htm and htu');
    }
    const request = requestOf(source);
    if (request === undefined) {
      throw new InvalidTokenError('malformed', 'the assertion is bound to a request');
    }
    if (htm !== request.method) {
      throw new InvalidTokenError('wrong_htm', 'the assertion is for another method');
    }
    const claimed = normalizedTarget(htu);
    const path = mountedPath(this.#checks.publicPathPrefix, requestPath(request.url));
    const actual =
      this.#binding.origin === undefined || path === undefined
        ? ''
        : normalizedTarget(`${this.#binding.origin}${path}`);
    if (claimed === '' || claimed !== actual) {
      throw new InvalidTokenError('wrong_htu', 'the assertion is for another URL');
    }
  }

  async #rememberAssertion(claims: Claims): Promise<void> {
    if (typeof claims.jti !== 'string' || claims.jti === '') {
      throw new InvalidTokenError('malformed', 'the assertion needs a nonempty jti');
    }
    const expiresAt = this.#verifier.refusedFrom(Number(claims.exp));
    const key = `assertion\n${this.#binding.issuer}\n${claims.jti}`;
    if (!(await rememberOnce(this.#binding.replays, key, expiresAt))) {
      throw new InvalidTokenError('replayed', 'the assertion has been used before');
    }
  }

  refusal(failure: unknown): Refusal {
    if (failure instanceof UntrustedSourceError || failure instanceof CrossOriginError) {
      return statusRefusal(403);
    }
    return statusRefusal(
      failure instanceof KeysUnavailableError || failure instanceof ReplayUnavailableError
        ? 503
        : 401,
    );
  }

  /**
   * Adapts the gate to a request type that `requestOf` and `peerOf` read the request and the peer
   * address from; the peer is only needed with `trustedProxies`.
   */
  admitting<Source>(
    requestOf: (source: Source) => HeaderSource | ResourceRequest,
    peerOf: (source: Source) => string | undefined,
  ): Admitting<Source> {
    return {
      verify: (source) => this.verify(requestOf(source), peerOf(source)),
      refusal: (failure) => this.refusal(failure),
    };
  }

  /**
   * `admitting` for a path where signing in is optional: an anonymous request verifies to
   * `undefined` (see `verifyOptional`).
   */
  admittingOptional<Source>(
    requestOf: (source: Source) => HeaderSource | ResourceRequest,
    peerOf: (source: Source) => string | undefined,
  ): Admitting<Source, Caller | undefined> {
    return {
      verify: (source) => this.verifyOptional(requestOf(source), peerOf(source)),
      refusal: (failure) => this.refusal(failure),
    };
  }

  /**
   * Wraps handler for a path where signing in is optional. The handler gets the caller of a valid
   * assertion, or `undefined` for an anonymous request (see `verifyOptional`); a failure is
   * answered as `protect` answers it. Every response, refusals included, carries
   * `Vary: Cookie, Authorization`, merged with any `Vary` the handler sets. A response the
   * runtime cannot rebuild (such as a 101 upgrade) passes through unchanged. A response with
   * immutable headers (one returned by `fetch` in Node, but not in Bun) is rebuilt with its status,
   * headers and body, but the copy has no `url` and `redirected`, which only the runtime can set:
   * record them before returning the upstream response.
   */
  protectOptional(
    handler: OptionalGateHandler,
    peerOf: (request: Request) => string | undefined = () => undefined,
  ): (request: Request) => Promise<Response> {
    const serve = protectRequests(
      this.admittingOptional((request: Request) => request, peerOf),
      handler,
    );
    return async (request) => varyingResponse(await serve(request));
  }

  /**
   * Wraps handler so it runs only for a verified caller. `peerOf` reads the connection's remote
   * address from the request and is needed with `trustedProxies`.
   */
  protect(
    handler: GateHandler,
    peerOf: (request: Request) => string | undefined = () => undefined,
  ): (request: Request) => Promise<Response> {
    return protectRequests(
      this.admitting((request: Request) => request, peerOf),
      handler,
    );
  }
}

/** The response with `Vary` merged: in place if its headers are mutable, else in a rebuilt copy. */
function varyingResponse(response: Response): Response {
  try {
    response.headers.set('vary', varyOnCredentials([response.headers.get('vary') ?? '']));
    return response;
  } catch (failure) {
    if (!(failure instanceof TypeError)) {
      throw failure;
    }
  }
  if (response.status < 200 || response.status > 599) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set('vary', varyOnCredentials([headers.get('vary') ?? '']));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function requestOf(source: HeaderSource | ResourceRequest): ResourceRequest | undefined {
  if (source instanceof Headers) {
    return undefined;
  }
  const { headers, method, url } = source as Partial<ResourceRequest>;
  const isRequest = source instanceof Request || headers instanceof Headers || isHeaderMap(headers);
  return isRequest && typeof method === 'string' && typeof url === 'string'
    ? (source as ResourceRequest)
    : undefined;
}

function isHeaderMap(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function headerSourceOf(source: HeaderSource | ResourceRequest): HeaderSource {
  return requestOf(source)?.headers ?? (source as HeaderSource);
}
