import * as oauth from 'oauth4webapi';
import { callerFromClaims, confirmationOf } from './caller.js';
import type { Caller } from './caller.js';
import { authFor, isConfidential } from './clientauth.js';
import type { ClientAuth } from './clientauth.js';
import { IntrospectionUnavailableError, InvalidTokenError, IsisError } from './errors.js';
import type { Issuer } from './issuer.js';
import { requestOptions } from './oauth.js';

export interface Introspection {
  readonly clientId: string;
  readonly auth: ClientAuth;
}

/** How long a token the issuer reported inactive is refused without asking again. */
export const INACTIVE_TOKEN_TTL_MS = 30_000;

/** The most inactive tokens remembered; when full, a new one is not remembered. */
export const INACTIVE_TOKEN_LIMIT = 4096;

export interface Introspected {
  readonly caller: Caller;
  readonly thumbprint: string | undefined;
}

export class Introspector {
  readonly #issuer: Issuer;
  readonly #client: oauth.Client;
  readonly #auth: ClientAuth;
  readonly #audience: string;
  /** SHA-256 (hex) of each token the issuer called inactive, with when the memory of it ends. */
  readonly #inactive = new Map<string, number>();

  constructor(issuer: Issuer, config: Introspection, audience: string) {
    if (config.clientId === '' || (config.auth as ClientAuth | undefined) === undefined) {
      throw new IsisError('isis: introspection needs a clientId and client authentication');
    }
    if (!isConfidential(config.auth)) {
      throw new IsisError('isis: client credentials and introspection need a confidential client');
    }
    const endpoint = issuer.metadata.introspection_endpoint;
    if (!endpoint) {
      throw new IsisError('isis: the issuer does not advertise an introspection_endpoint');
    }
    this.#issuer = issuer;
    this.#client = { client_id: config.clientId };
    this.#auth = authFor(
      config.auth,
      issuer.profile,
      issuer.metadata.introspection_endpoint_auth_methods_supported ??
        issuer.metadata.token_endpoint_auth_methods_supported,
      endpoint,
    );
    this.#audience = audience;
  }

  async introspect(token: string): Promise<Introspected> {
    const digest = await sha256Hex(token);
    if (this.#remembersInactive(digest)) {
      throw new InvalidTokenError('inactive');
    }
    const response = await this.#request(token);
    if (!response.active) {
      this.#rememberInactive(digest);
      throw new InvalidTokenError('inactive');
    }
    this.#issuer.profile.checkIntrospectionIssuer(response.iss, this.#issuer.url);
    const audiences = Array.isArray(response.aud) ? response.aud : [response.aud];
    if (!audiences.includes(this.#audience)) {
      throw new InvalidTokenError('wrong_aud');
    }
    const thumbprint = confirmationOf(response);
    requireMatchingTokenType(response.token_type, thumbprint);
    return { caller: callerFromClaims(response, this.#issuer.profile, 'oauth'), thumbprint };
  }

  #remembersInactive(digest: string): boolean {
    const expiry = this.#inactive.get(digest);
    if (expiry === undefined) {
      return false;
    }
    if (this.#issuer.now().getTime() < expiry) {
      return true;
    }
    this.#inactive.delete(digest);
    return false;
  }

  #rememberInactive(digest: string): void {
    const now = this.#issuer.now().getTime();
    if (this.#inactive.size >= INACTIVE_TOKEN_LIMIT) {
      for (const [stored, expiry] of this.#inactive) {
        if (now >= expiry) {
          this.#inactive.delete(stored);
        }
      }
    }
    if (this.#inactive.size < INACTIVE_TOKEN_LIMIT) {
      this.#inactive.set(digest, now + INACTIVE_TOKEN_TTL_MS);
    }
  }

  async #request(token: string): Promise<oauth.IntrospectionResponse> {
    const options = {
      additionalParameters: { token_type_hint: 'access_token' },
      ...requestOptions(this.#issuer),
    };
    try {
      const response = await oauth.introspectionRequest(
        this.#issuer.metadata,
        this.#client,
        this.#auth,
        token,
        options,
      );
      return await oauth.processIntrospectionResponse(
        this.#issuer.metadata,
        this.#client,
        response,
      );
    } catch (failure) {
      throw new IntrospectionUnavailableError(
        failure instanceof Error ? failure.message : String(failure),
        { cause: failure },
      );
    }
  }
}

async function sha256Hex(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function requireMatchingTokenType(tokenType: string | undefined, thumbprint: string | undefined) {
  const declaredBound = tokenType?.toLowerCase() === 'dpop';
  if (declaredBound !== (thumbprint !== undefined)) {
    throw new InvalidTokenError('malformed', 'introspection token_type and cnf disagree');
  }
}
