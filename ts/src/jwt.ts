import { decodeProtectedHeader } from 'jose';
import type { Claims } from './caller.js';
import { InvalidTokenError } from './errors.js';
import type { KeySet } from './keyset.js';

export const TYPE_ASSERTION = 'isis-assertion+jwt';
export const TYPE_ACCESS_TOKEN = 'at+jwt';
export const TYPE_LOGOUT_TOKEN = 'logout+jwt';

export interface VerifierContext {
  readonly url: string;
  readonly keys: KeySet;
  readonly leewaySeconds: number;
  now(): Date;
}

export class TypedVerifier {
  readonly #context: VerifierContext;
  readonly #type: string;
  readonly #audience: string;

  constructor(context: VerifierContext, type: string, audience: string) {
    this.#context = context;
    this.#type = type;
    this.#audience = audience;
  }

  async verify(token: string): Promise<Claims> {
    this.#checkHeader(token);
    const payload = await this.#context.keys.verify(token);
    const claims = parseClaims(payload);
    this.#checkClaims(claims);
    return claims;
  }

  #checkHeader(token: string): void {
    const header = decodeHeader(token);
    if (header.alg !== 'RS256') {
      throw new InvalidTokenError('disallowed_alg', `alg ${String(header.alg)} is not accepted`);
    }
    if (header.typ !== this.#type) {
      throw new InvalidTokenError('wrong_typ', `expected ${this.#type}`);
    }
    if (typeof header.kid !== 'string' || header.kid === '') {
      throw new InvalidTokenError('unknown_kid', 'the token names no key');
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

  #checkTimeWindow(times: { exp: number; iat: number; nbf: unknown }): void {
    const now = this.#context.now().getTime() / 1000;
    const leeway = this.#context.leewaySeconds;
    if (now >= times.exp + leeway) {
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
