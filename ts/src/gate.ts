import type { Caller } from './caller.js';
import { callerFromClaims } from './caller.js';
import { protectRequests } from './admission.js';
import type { CallerHandler } from './admission.js';
import { KeysUnavailableError, NoCredentialError } from './errors.js';
import { readHeader, statusRefusal } from './http.js';
import type { HeaderSource, Refusal } from './http.js';
import type { TypedVerifier } from './jwt.js';

export const ASSERTION_HEADER = 'x-isis-assertion';

export type GateHandler = CallerHandler;

export class Gate {
  readonly #verifier: TypedVerifier;

  constructor(verifier: TypedVerifier) {
    this.#verifier = verifier;
  }

  async verify(source: HeaderSource): Promise<Caller> {
    const assertion = readHeader(source, ASSERTION_HEADER);
    if (assertion === undefined || assertion === '') {
      throw new NoCredentialError();
    }
    return callerFromClaims(await this.#verifier.verify(assertion));
  }

  refusal(failure: unknown): Refusal {
    return statusRefusal(failure instanceof KeysUnavailableError ? 503 : 401);
  }

  protect(handler: GateHandler): (request: Request) => Promise<Response> {
    return protectRequests(this, handler);
  }
}
