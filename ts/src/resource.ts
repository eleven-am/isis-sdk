import { protectRequests } from './admission.js';
import type { CallerHandler } from './admission.js';
import { parseAddress } from './address.js';
import type { Caller, Claims } from './caller.js';
import { callerFromClaims, confirmationOf, hasScope } from './caller.js';
import { formatChallenge, SCHEME_BEARER, SCHEME_DPOP } from './challenge.js';
import type { ChallengeParameter } from './challenge.js';
import { DPoPVerifier, PROOF_ALGORITHMS } from './dpop.js';
import {
  DPoPProofError,
  InvalidTokenError,
  IntrospectionUnavailableError,
  IsisError,
  KeysUnavailableError,
  NoCredentialError,
  ReplayUnavailableError,
} from './errors.js';
import { readHeader, statusRefusal } from './http.js';
import type { Refusal, ResourceRequest } from './http.js';
import { Introspector } from './introspection.js';
import type { Introspection } from './introspection.js';
import type { Issuer } from './issuer.js';
import { TypedVerifier } from './jwt.js';

export const METADATA_ROOT = '/.well-known/oauth-protected-resource';

export interface ResourceConfig {
  readonly uri: string;
  readonly audience?: string;
  readonly introspection?: Introspection;
  readonly publicUrl?: (request: ResourceRequest) => URL | string;
}

interface PresentedCredential {
  readonly scheme: string;
  readonly token: string;
}

export class Requirement {
  readonly scopes: readonly string[];
  readonly anyOf: boolean;

  constructor(scopes: readonly string[], anyOf = false) {
    this.scopes = scopes;
    this.anyOf = anyOf;
  }

  isMetBy(caller: Caller): boolean {
    const held = (scope: string): boolean => hasScope(caller, scope);
    return this.anyOf ? this.scopes.some(held) : this.scopes.every(held);
  }

  /** The scope an `insufficient_scope` challenge names: every scope, or only the first of an any-of requirement. */
  challengeScope(): string {
    return (this.anyOf ? this.scopes.slice(0, 1) : this.scopes).join(' ');
  }
}

/** Requires the caller to hold every one of the scopes. */
export function requireScope(...scopes: string[]): Requirement {
  return new Requirement(scopes);
}

/**
 * Requires the caller to hold at least one of the scopes; with no scopes
 * listed nobody is admitted, unlike `requireScope` with none. List the
 * least-privileged scope first: a refusal names only the first scope in its challenge.
 */
export function requireAnyScope(...scopes: string[]): Requirement {
  return new Requirement(scopes, true);
}

export type ResourceHandler = CallerHandler;

export class Resource {
  readonly uri: string;
  readonly metadataUrl: string;
  readonly #origin: string;
  readonly #publicUrl: ((request: ResourceRequest) => URL | string) | undefined;
  readonly #issuer: Issuer;
  readonly #verifier: TypedVerifier;
  readonly #proofs: DPoPVerifier;
  readonly #introspector: Introspector | undefined;

  constructor(issuer: Issuer, config: ResourceConfig) {
    const address = parseAddress(config.uri);
    if (address === undefined) {
      throw new IsisError('isis: the resource URI must be an absolute URL');
    }
    this.uri = address.canonical;
    this.metadataUrl = `${address.origin}${METADATA_ROOT}${address.path.replace(/\/+$/, '')}`;
    this.#origin = address.origin;
    this.#publicUrl = config.publicUrl;
    this.#issuer = issuer;
    const audience =
      config.audience === undefined || config.audience === '' ? this.uri : config.audience;
    this.#verifier = new TypedVerifier(issuer, audience, ...issuer.profile.accessTokenTypes);
    this.#proofs = new DPoPVerifier(() => issuer.now(), issuer.replayStore);
    this.#introspector =
      config.introspection === undefined
        ? undefined
        : new Introspector(issuer, config.introspection, audience);
  }

  async verify(request: ResourceRequest): Promise<Caller> {
    const credential = presentedCredential(readHeader(request.headers, 'authorization'));
    if (this.#introspector !== undefined && !isCompactJws(credential.token)) {
      return this.#verifyOpaque(this.#introspector, request, credential);
    }
    const claims = await this.#verifier.verify(credential.token);
    if (this.#issuer.profile.refusesIdentityTokenClaims()) {
      refuseIdToken(claims);
    }
    const thumbprint = confirmationOf(claims);
    await this.#proveBinding(request, credential, thumbprint);
    if (this.#introspector === undefined) {
      return callerFromClaims(claims, this.#issuer.profile, 'oauth');
    }
    const introspected = await this.#introspector.introspect(credential.token);
    if (introspected.thumbprint !== thumbprint) {
      throw new InvalidTokenError('sender_constrained', 'introspection disagrees on the binding');
    }
    return introspected.caller;
  }

  async #verifyOpaque(
    introspector: Introspector,
    request: ResourceRequest,
    credential: PresentedCredential,
  ): Promise<Caller> {
    const introspected = await introspector.introspect(credential.token);
    await this.#proveBinding(request, credential, introspected.thumbprint);
    return introspected.caller;
  }

  refusal(failure: unknown, request?: ResourceRequest): Refusal {
    if (
      failure instanceof KeysUnavailableError ||
      failure instanceof IntrospectionUnavailableError ||
      failure instanceof ReplayUnavailableError
    ) {
      return statusRefusal(503);
    }
    if (failure instanceof NoCredentialError) {
      return this.#challenges(401, [SCHEME_BEARER, SCHEME_DPOP], []);
    }
    if (failure instanceof DPoPProofError) {
      return this.#challenges(401, [SCHEME_DPOP], [{ name: 'error', value: 'invalid_dpop_proof' }]);
    }
    const boundToDPoP =
      failure instanceof InvalidTokenError && failure.reason === 'sender_constrained';
    const scheme = boundToDPoP ? SCHEME_DPOP : this.#presentedScheme(request);
    return this.#challenges(401, [scheme], [{ name: 'error', value: 'invalid_token' }]);
  }

  authorize(
    caller: Caller,
    requirements: readonly Requirement[],
    request?: ResourceRequest,
  ): Refusal | undefined {
    for (const requirement of requirements) {
      if (!requirement.isMetBy(caller)) {
        return this.#challenges(
          403,
          [this.#presentedScheme(request)],
          [
            { name: 'error', value: 'insufficient_scope' },
            { name: 'scope', value: requirement.challengeScope() },
          ],
        );
      }
    }
    return undefined;
  }

  protect(
    handler: ResourceHandler,
    ...requirements: Requirement[]
  ): (request: Request) => Promise<Response> {
    return protectRequests(this, handler, (caller, request) =>
      this.authorize(caller, requirements, request),
    );
  }

  async #proveBinding(
    request: ResourceRequest,
    credential: PresentedCredential,
    thumbprint: string | undefined,
  ): Promise<void> {
    const presentedAsDPoP = credential.scheme === SCHEME_DPOP;
    if (thumbprint === undefined) {
      if (presentedAsDPoP) {
        throw new InvalidTokenError('sender_constrained', 'the token is not DPoP-bound');
      }
      return;
    }
    if (!presentedAsDPoP) {
      throw new InvalidTokenError('sender_constrained', 'a DPoP-bound token needs the DPoP scheme');
    }
    await this.#proofs.verify({
      proof: readHeader(request.headers, 'dpop'),
      method: request.method,
      url: this.#publicUrlOf(request),
      accessToken: credential.token,
      thumbprint,
    });
  }

  #publicUrlOf(request: ResourceRequest): string {
    if (this.#publicUrl !== undefined) {
      return String(this.#publicUrl(request));
    }
    return `${this.#origin}${requestPath(request.url)}`;
  }

  #presentedScheme(request: ResourceRequest | undefined): string {
    const authorization =
      request === undefined ? undefined : readHeader(request.headers, 'authorization');
    return schemeOf(authorization) === SCHEME_DPOP.toLowerCase() ? SCHEME_DPOP : SCHEME_BEARER;
  }

  #challenges(
    status: number,
    schemes: readonly string[],
    parameters: ChallengeParameter[],
  ): Refusal {
    const lines = schemes.map((scheme) =>
      formatChallenge(scheme, [
        ...parameters,
        ...(scheme === SCHEME_DPOP ? [{ name: 'algs', value: PROOF_ALGORITHMS.join(' ') }] : []),
        { name: 'resource_metadata', value: this.metadataUrl },
      ]),
    );
    return statusRefusal(status, { 'www-authenticate': lines });
  }
}

const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const IDENTITY_TOKEN_CLAIMS = ['nonce', 'at_hash', 'c_hash'];

function isCompactJws(token: string): boolean {
  return COMPACT_JWS.test(token);
}

function refuseIdToken(claims: Claims): void {
  const carried = IDENTITY_TOKEN_CLAIMS.find((name) => name in claims);
  if (carried !== undefined) {
    throw new InvalidTokenError('malformed', `an access token must not carry ${carried}`);
  }
}

function schemeOf(authorization: string | undefined): string {
  const trimmed = (authorization ?? '').trim();
  const separator = trimmed.indexOf(' ');
  return (separator === -1 ? trimmed : trimmed.slice(0, separator)).toLowerCase();
}

function presentedCredential(authorization: string | undefined): PresentedCredential {
  const trimmed = (authorization ?? '').trim();
  const separator = trimmed.indexOf(' ');
  const token = separator === -1 ? '' : trimmed.slice(separator + 1).trim();
  const scheme = [SCHEME_BEARER, SCHEME_DPOP].find(
    (known) => known.toLowerCase() === schemeOf(trimmed),
  );
  if (scheme === undefined || token === '') {
    throw new NoCredentialError();
  }
  return { scheme, token };
}

function requestPath(url: string): string {
  const target = url.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/, '');
  return target.replace(/[?#].*$/s, '');
}
