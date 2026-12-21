import { protectRequests } from './admission.js';
import type { CallerHandler } from './admission.js';
import { parseAddress } from './address.js';
import type { Caller } from './caller.js';
import { callerFromClaims, hasConfirmation, hasScope } from './caller.js';
import { formatChallenge, SCHEME_BEARER, SCHEME_DPOP } from './challenge.js';
import type { ChallengeParameter } from './challenge.js';
import {
  InvalidTokenError,
  IntrospectionUnavailableError,
  IsisError,
  KeysUnavailableError,
  NoCredentialError,
} from './errors.js';
import { readHeader, statusRefusal } from './http.js';
import type { HeaderSource, Refusal } from './http.js';
import { Introspector } from './introspection.js';
import type { Introspection } from './introspection.js';
import type { Issuer } from './issuer.js';
import { TYPE_ACCESS_TOKEN, TypedVerifier } from './jwt.js';

export const METADATA_ROOT = '/.well-known/oauth-protected-resource';

export interface ResourceConfig {
  readonly uri: string;
  readonly introspection?: Introspection;
}

export class Requirement {
  readonly scopes: readonly string[];

  constructor(scopes: readonly string[]) {
    this.scopes = scopes;
  }

  missingFrom(caller: Caller): string[] {
    return this.scopes.filter((scope) => !hasScope(caller, scope));
  }
}

export function requireScope(...scopes: string[]): Requirement {
  return new Requirement(scopes);
}

export type ResourceHandler = CallerHandler;

export class Resource {
  readonly uri: string;
  readonly metadataUrl: string;
  readonly #verifier: TypedVerifier;
  readonly #introspector: Introspector | undefined;

  constructor(issuer: Issuer, config: ResourceConfig) {
    const address = parseAddress(config.uri);
    if (address === undefined) {
      throw new IsisError('isis: the resource URI must be an absolute URL');
    }
    this.uri = address.canonical;
    this.metadataUrl = `${address.origin}${METADATA_ROOT}${address.path.replace(/\/+$/, '')}`;
    this.#verifier = new TypedVerifier(issuer, TYPE_ACCESS_TOKEN, this.uri);
    this.#introspector =
      config.introspection === undefined
        ? undefined
        : new Introspector(issuer, config.introspection, this.uri);
  }

  async verify(source: HeaderSource): Promise<Caller> {
    const token = bearerToken(readHeader(source, 'authorization'));
    const claims = await this.#verifier.verify(token);
    if (hasConfirmation(claims)) {
      throw new InvalidTokenError('sender_constrained');
    }
    if (this.#introspector !== undefined) {
      return this.#introspector.introspect(token);
    }
    return callerFromClaims(claims, 'oauth');
  }

  refusal(failure: unknown): Refusal {
    if (
      failure instanceof KeysUnavailableError ||
      failure instanceof IntrospectionUnavailableError
    ) {
      return statusRefusal(503);
    }
    if (failure instanceof NoCredentialError) {
      return this.#challenge(401, []);
    }
    return this.#challenge(401, [{ name: 'error', value: 'invalid_token' }]);
  }

  authorize(caller: Caller, requirements: readonly Requirement[]): Refusal | undefined {
    for (const requirement of requirements) {
      const missing = requirement.missingFrom(caller);
      if (missing.length > 0) {
        return this.#challenge(403, [
          { name: 'error', value: 'insufficient_scope' },
          { name: 'scope', value: missing.join(' ') },
        ]);
      }
    }
    return undefined;
  }

  protect(
    handler: ResourceHandler,
    ...requirements: Requirement[]
  ): (request: Request) => Promise<Response> {
    return protectRequests(this, handler, (caller) => this.authorize(caller, requirements));
  }

  #challenge(status: number, parameters: ChallengeParameter[]): Refusal {
    const challenge = formatChallenge(SCHEME_BEARER, [
      ...parameters,
      { name: 'resource_metadata', value: this.metadataUrl },
    ]);
    return statusRefusal(status, { 'www-authenticate': challenge });
  }
}

function bearerToken(authorization: string | undefined): string {
  const trimmed = (authorization ?? '').trim();
  if (trimmed === '') {
    throw new NoCredentialError();
  }
  const separator = trimmed.indexOf(' ');
  const scheme = separator === -1 ? trimmed : trimmed.slice(0, separator);
  const token = separator === -1 ? '' : trimmed.slice(separator + 1).trim();
  if (scheme.toLowerCase() === SCHEME_DPOP.toLowerCase()) {
    throw new InvalidTokenError(
      'sender_constrained',
      'DPoP-bound tokens are not accepted by this resource',
    );
  }
  if (scheme.toLowerCase() !== SCHEME_BEARER.toLowerCase() || token === '') {
    throw new NoCredentialError();
  }
  return token;
}
