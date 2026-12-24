import type { Caller } from './caller.js';
import { callerFromClaims } from './caller.js';
import { protectRequests } from './admission.js';
import type { Admitting, CallerHandler } from './admission.js';
import {
  CrossOriginError,
  KeysUnavailableError,
  NoCredentialError,
  UntrustedSourceError,
} from './errors.js';
import type { GateChecks } from './gatechecks.js';
import { readHeader, statusRefusal } from './http.js';
import type { HeaderSource, Refusal } from './http.js';
import type { TypedVerifier } from './jwt.js';
import type { Profile } from './profile.js';

export type GateHandler = CallerHandler;

export class Gate {
  readonly #verifier: TypedVerifier;
  readonly #profile: Profile;
  readonly #header: string;
  readonly #checks: GateChecks;

  constructor(verifier: TypedVerifier, profile: Profile, header: string, checks: GateChecks) {
    this.#verifier = verifier;
    this.#profile = profile;
    this.#header = header;
    this.#checks = checks;
  }

  /**
   * Returns the caller the request's assertion describes. With `trustedProxies` it first refuses
   * a `peer` (the connection's remote address) outside the listed prefixes with
   * `UntrustedSourceError`; with `sessionOrigins` it refuses a session caller whose `Origin`
   * header is not allowed with `CrossOriginError`.
   */
  async verify(source: HeaderSource, peer?: string): Promise<Caller> {
    this.#checks.checkPeer(peer);
    const assertion = readHeader(source, this.#header);
    if (assertion === undefined || assertion === '') {
      throw new NoCredentialError();
    }
    const caller = callerFromClaims(
      await this.#verifier.verify(assertion),
      this.#profile,
      this.#profile.gateCredential,
    );
    this.#checks.checkOrigin(source, caller);
    return caller;
  }

  refusal(failure: unknown): Refusal {
    if (failure instanceof UntrustedSourceError || failure instanceof CrossOriginError) {
      return statusRefusal(403);
    }
    return statusRefusal(failure instanceof KeysUnavailableError ? 503 : 401);
  }

  /**
   * Adapts the gate to a request type whose headers and peer address `headersOf` and `peerOf`
   * read; the peer is only needed with `trustedProxies`.
   */
  admitting<Source>(
    headersOf: (source: Source) => HeaderSource,
    peerOf: (source: Source) => string | undefined,
  ): Admitting<Source> {
    return {
      verify: (source) => this.verify(headersOf(source), peerOf(source)),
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
