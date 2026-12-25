import type { Caller, Claims } from './caller.js';
import { callerFromClaims } from './caller.js';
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
import { readHeader, requestPath, statusRefusal } from './http.js';
import type { HeaderSource, Refusal, ResourceRequest } from './http.js';
import type { TypedVerifier } from './jwt.js';
import type { Profile } from './profile.js';
import { rememberOnce } from './replay.js';
import type { ReplayStore } from './replay.js';
import { normalizedTarget } from './target.js';

export type GateHandler = CallerHandler;

/** What a gate needs, besides the assertion verifier, to bind and remember assertions. */
export interface GateBinding {
  /** The application's public origin; undefined when the audience is not a URL. */
  readonly origin: string | undefined;
  readonly issuer: string;
  readonly replays: ReplayStore;
  /** The issuer's clock leeway: an assertion stays acceptable, so remembered, this long after `exp`. */
  readonly leewaySeconds: number;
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
   * An isis assertion that carries `htm` and `htu` must match the request's method and its URL at
   * the application's public origin (query and fragment ignored), or it fails with
   * `InvalidTokenError`; that needs a request (`Request`, or an object with `headers`, `method`
   * and `url`), and a bare header source is refused for such an assertion. One that carries only
   * one of them is malformed, and one that carries neither, from an older isis server, is not
   * bound to a request. Every isis assertion with a `jti` is accepted once, and remembered until
   * its `exp` plus the clock leeway, as long as the verifier accepts it: a second presentation
   * fails with `InvalidTokenError`, and a replay store that cannot record it with
   * `ReplayUnavailableError`. Assertions of a standard profile are neither bound nor remembered:
   * the gate in front of the application owns their lifetime.
   */
  async verify(source: HeaderSource | ResourceRequest, peer?: string): Promise<Caller> {
    this.#checks.checkPeer(peer);
    const assertion = readHeader(headerSourceOf(source), this.#header);
    if (assertion === undefined || assertion === '') {
      throw new NoCredentialError();
    }
    const claims = await this.#verifier.verify(assertion);
    if (this.#profile.name === 'isis') {
      this.#checkBinding(claims, source);
      await this.#rememberAssertion(claims);
    }
    const caller = callerFromClaims(claims, this.#profile, this.#profile.gateCredential);
    this.#checks.checkOrigin(headerSourceOf(source), caller);
    return caller;
  }

  #checkBinding(claims: Claims, source: HeaderSource | ResourceRequest): void {
    const { htm, htu } = claims;
    if (htm === undefined && htu === undefined) {
      return;
    }
    if (htm === undefined || htu === undefined) {
      throw new InvalidTokenError('malformed', 'the assertion carries only one of htm and htu');
    }
    const request = requestOf(source);
    if (request === undefined || typeof htm !== 'string' || typeof htu !== 'string') {
      throw new InvalidTokenError('malformed', 'the assertion is bound to a request');
    }
    if (htm !== request.method) {
      throw new InvalidTokenError('wrong_htm', 'the assertion is for another method');
    }
    const claimed = normalizedTarget(htu);
    const actual =
      this.#binding.origin === undefined
        ? ''
        : normalizedTarget(`${this.#binding.origin}${requestPath(request.url)}`);
    if (claimed === '' || claimed !== actual) {
      throw new InvalidTokenError('wrong_htu', 'the assertion is for another URL');
    }
  }

  async #rememberAssertion(claims: Claims): Promise<void> {
    if (typeof claims.jti !== 'string' || claims.jti === '') {
      return;
    }
    const expiresAt = new Date((Number(claims.exp) + this.#binding.leewaySeconds) * 1000);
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
