import type { Caller } from './caller.js';
import { callerFromClaims } from './caller.js';
import { protectRequests } from './admission.js';
import type { CallerHandler } from './admission.js';
import { KeysUnavailableError, NoCredentialError } from './errors.js';
import { readHeader, statusRefusal } from './http.js';
import type { HeaderSource, Refusal } from './http.js';
import type { TypedVerifier } from './jwt.js';
import type { Profile } from './profile.js';

export type GateHandler = CallerHandler;

export class Gate {
  readonly #verifier: TypedVerifier;
  readonly #profile: Profile;
  readonly #header: string;

  constructor(verifier: TypedVerifier, profile: Profile, header: string) {
    this.#verifier = verifier;
    this.#profile = profile;
    this.#header = header;
  }

  async verify(source: HeaderSource): Promise<Caller> {
    const assertion = readHeader(source, this.#header);
    if (assertion === undefined || assertion === '') {
      throw new NoCredentialError();
    }
    return callerFromClaims(
      await this.#verifier.verify(assertion),
      this.#profile,
      this.#profile.gateCredential,
    );
  }

  refusal(failure: unknown): Refusal {
    return statusRefusal(failure instanceof KeysUnavailableError ? 503 : 401);
  }

  protect(handler: GateHandler): (request: Request) => Promise<Response> {
    return protectRequests(this, handler);
  }
}
