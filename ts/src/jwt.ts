import { decodeProtectedHeader } from 'jose';
import type { Claims } from './caller.js';
import { InvalidTokenError } from './errors.js';
import type { KeySet } from './keyset.js';
import type { Profile } from './profile.js';

export interface VerifierContext {
  readonly url: string;
  readonly profile: Profile;
  readonly algorithms: readonly string[];
  readonly keys: KeySet;
  readonly leewaySeconds: number;
  now(): Date;
}

export class TypedVerifier {
  readonly #context: VerifierContext;
  readonly #types: readonly string[];
  readonly #audience: string;

  constructor(context: VerifierContext, audience: string, ...types: string[]) {
    this.#context = context;
    this.#types = types;
    this.#audience = audience;
  }

  async verify(token: string): Promise<Claims> {
    this.#checkHeader(token);
    const payload = await this.#context.keys.verify(token, this.#context.algorithms);
    const claims = parseClaims(payload);
    this.#checkClaims(claims);
    return claims;
  }

  #checkHeader(token: string): void {
    const header = decodeHeader(token);
    if (typeof header.alg !== 'string' || !this.#context.algorithms.includes(header.alg)) {
      throw new InvalidTokenError('disallowed_alg', `alg ${String(header.alg)} is not accepted`);
    }
    if (!this.#context.profile.typeMatches(this.#types, header.typ)) {
      throw new InvalidTokenError('wrong_typ', `expected ${this.#types.join(' or ')}`);
    }
  }

  #checkClaims(claims: Claims): void {
    const { exp, iat, nbf } = claims;
    if (typeof exp !== 'number' || typeof iat !== 'number') {
      throw new InvalidTokenError('malformed', 'exp and iat are required');
    }
    if (claims.iss !== this.#context.url) {
      throw new InvalidTokenError('wrong_iss');
    }
    if (!audiencesOf(claims.aud).includes(this.#audience)) {
      throw new InvalidTokenError('wrong_aud');
    }
    this.#checkTimeWindow({ exp, iat, nbf });
  }

  /**
   * The first instant at which this verifier no longer accepts a token that expires at `exp`
   * (seconds since the epoch): one millisecond past `exp` plus the clock leeway, the last instant
   * it accepts, as in the Go and Rust SDKs. A token verifies at every earlier instant, so a record
   * held until this instant covers all of them.
   */
  refusedFrom(exp: number): Date {
    return new Date((exp + this.#context.leewaySeconds) * 1000 + 1);
  }

  #checkTimeWindow(times: { exp: number; iat: number; nbf: unknown }): void {
    const nowMs = this.#context.now().getTime();
    const now = nowMs / 1000;
    const leeway = this.#context.leewaySeconds;
    if (nowMs >= this.refusedFrom(times.exp).getTime()) {
      throw new InvalidTokenError('expired');
    }
    if (typeof times.nbf === 'number' && now + leeway < times.nbf) {
      throw new InvalidTokenError('not_yet_valid');
    }
    if (now + leeway < times.iat) {
      throw new InvalidTokenError('not_yet_valid');
    }
  }
}

function decodeHeader(token: string): ReturnType<typeof decodeProtectedHeader> {
  try {
    return decodeProtectedHeader(token);
  } catch (failure) {
    throw new InvalidTokenError('malformed', 'the token is not a compact JWS', { cause: failure });
  }
}

function parseClaims(payload: Uint8Array): Claims {
  let decoded: unknown;
  try {
    decoded = JSON.parse(new TextDecoder().decode(payload));
  } catch (failure) {
    throw new InvalidTokenError('malformed', 'the payload is not JSON', { cause: failure });
  }
  if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) {
    throw new InvalidTokenError('malformed', 'the payload is not a JSON object');
  }
  return decoded as Claims;
}

function audiencesOf(audience: unknown): readonly unknown[] {
  return Array.isArray(audience) ? audience : [audience];
}
