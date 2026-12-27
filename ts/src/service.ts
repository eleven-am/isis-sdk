import * as oauth from 'oauth4webapi';
import type { CryptoKeyPair } from 'oauth4webapi';
import { parseAddress } from './address.js';
import {
  ACCOUNT_DELETIONS_PATH,
  ACCOUNT_DELETIONS_SCOPE,
  BUILT_IN_RESOURCE_PATH,
  DELETIONS_PAGE_SIZE,
  decodeDeletionsPage,
  deletionsRefusal,
  invalidFeed,
} from './deletions.js';
import type { DeletionHandler, DeletionsPage } from './deletions.js';
import { isConfidential } from './clientauth.js';
import type { ClientAuth } from './clientauth.js';
import { IsisError, TargetOutsideResourceError } from './errors.js';
import type { Issuer } from './issuer.js';
import { oauthClient, requestOptions } from './oauth.js';
import { TokenEndpoint } from './tokenendpoint.js';
import type { Tokens } from './tokenendpoint.js';

export const TOKEN_RENEWAL_MARGIN_MS = 60_000;

const RESERVED_TOKEN_PARAMETERS: readonly string[] = [
  'grant_type',
  'client_id',
  'client_secret',
  'client_assertion',
  'client_assertion_type',
  'scope',
  'resource',
  'code',
  'code_verifier',
  'redirect_uri',
  'refresh_token',
  'subject_token',
  'subject_token_type',
  'requested_token_type',
  'actor_token',
  'actor_token_type',
];

export interface ServiceConfig {
  readonly clientId: string;
  readonly auth: ClientAuth;
  readonly dpopKey?: CryptoKeyPair;
  readonly omitResource?: boolean;
  readonly tokenParameters?: Readonly<Record<string, string>>;
}

export type ResourceFetch = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export class TokenSource {
  readonly #issuer: Issuer;
  readonly #renew: () => Promise<Tokens>;
  #current: Tokens | undefined;
  #inflight: Promise<Tokens> | undefined;

  constructor(issuer: Issuer, renew: () => Promise<Tokens>) {
    this.#issuer = issuer;
    this.#renew = renew;
  }

  async token(): Promise<Tokens> {
    if (this.#current !== undefined && this.#isValid(this.#current)) {
      return this.#current;
    }
    if (this.#inflight === undefined) {
      this.#inflight = this.#fetch();
      return this.#inflight;
    }
    const shared = await this.#inflight;
    return shared.expiresAt === undefined ? this.#renew() : shared;
  }

  async #fetch(): Promise<Tokens> {
    try {
      this.#current = await this.#renew();
      return this.#current;
    } finally {
      this.#inflight = undefined;
    }
  }

  #isValid(tokens: Tokens): boolean {
    return (
      tokens.expiresAt !== undefined &&
      tokens.expiresAt.getTime() - TOKEN_RENEWAL_MARGIN_MS > this.#issuer.now().getTime()
    );
  }
}

class GrantShape {
  readonly #omitResource: boolean;
  readonly #parameters: Readonly<Record<string, string>>;

  constructor(issuer: Issuer, config: ServiceConfig) {
    this.#omitResource = config.omitResource ?? false;
    this.#parameters = { ...config.tokenParameters };
    const names = Object.keys(this.#parameters);
    if (issuer.profile.requiresResource() && (this.#omitResource || names.length > 0)) {
      throw new IsisError('isis: omitResource and tokenParameters need a standard profile');
    }
    const refused = names.find((name) => name === '' || RESERVED_TOKEN_PARAMETERS.includes(name));
    if (refused !== undefined) {
      throw new IsisError(`isis: tokenParameters cannot set "${refused}"`);
    }
  }

  parametersFor(resource: string): Readonly<Record<string, string>> {
    return resource === '' || this.#omitResource
      ? this.#parameters
      : { ...this.#parameters, resource };
  }
}

interface Outgoing {
  readonly url: URL;
  readonly method: string;
  readonly headers: Headers;
  readonly body: oauth.ProtectedResourceRequestBody;
  readonly signal: AbortSignal | undefined;
  readonly replayable: boolean;
}

interface Delivery {
  readonly response: Response;
  readonly demandsNonce: boolean;
}

export class ServiceClient {
  readonly #issuer: Issuer;
  readonly #endpoint: TokenEndpoint;
  readonly #dpop: oauth.DPoPHandle | undefined;
  readonly #shape: GrantShape;
  #deletions: ResourceFetch | undefined;

  constructor(issuer: Issuer, config: ServiceConfig) {
    if (config.clientId === '') {
      throw new IsisError('isis: clientId is required');
    }
    if ((config.auth as ClientAuth | undefined) === undefined) {
      throw new IsisError('isis: client authentication is required');
    }
    if (!isConfidential(config.auth)) {
      throw new IsisError('isis: client credentials and introspection need a confidential client');
    }
    this.#issuer = issuer;
    this.#shape = new GrantShape(issuer, config);
    this.#dpop =
      config.dpopKey === undefined
        ? undefined
        : oauth.DPoP(oauthClient(config.clientId, issuer), config.dpopKey, {
            [oauth.modifyAssertion]: (_header, payload) => {
              payload.iat = Math.floor(issuer.now().getTime() / 1000);
            },
          });
    this.#endpoint = new TokenEndpoint(issuer, config.clientId, config.auth, this.#dpop);
  }

  tokenSource(resource: string, ...scopes: string[]): TokenSource {
    const parameters = this.#shape.parametersFor(resource);
    return new TokenSource(this.#issuer, () =>
      this.#endpoint.clientCredentials(parameters, scopes),
    );
  }

  fetch(resource: string, ...scopes: string[]): ResourceFetch {
    const source = this.tokenSource(resource, ...scopes);
    return async (input, init) => {
      const outgoing = await outgoingOf(input, init);
      this.#requireTargetWithin(resource, outgoing.url);
      const tokens = await source.token();
      const first = await this.#deliver(outgoing, tokens);
      if (!first.demandsNonce || !outgoing.replayable) {
        return first.response;
      }
      await first.response.body?.cancel();
      return (await this.#deliver(outgoing, tokens)).response;
    };
  }

  exchange(subjectToken: string, targetUri: string, ...scopes: string[]): Promise<Tokens> {
    return this.#endpoint.exchange(subjectToken, this.#shape.parametersFor(targetUri), scopes);
  }

  /**
   * Reads the page of account deletions whose `seq` is greater than `after` (0 reads from the
   * start). The service needs the `isis.account_deletions` grant in isis; the token is for the
   * built-in isis resource, kept and renewed by the client.
   *
   * Rejects with an `OAuthError` carrying the challenge's code for a 401 or 403 answer
   * (`insufficient_scope` when the grant is missing), and with the code `invalid_response` for a
   * response that breaks the feed contract.
   */
  async deletedAccounts(after: number): Promise<DeletionsPage> {
    if (!Number.isSafeInteger(after) || after < 0) {
      throw new IsisError('isis: the deletions cursor must be a non-negative integer');
    }
    this.#deletions ??= this.fetch(
      this.#issuer.url + BUILT_IN_RESOURCE_PATH,
      ACCOUNT_DELETIONS_SCOPE,
    );
    const query = new URLSearchParams({ after: String(after), limit: String(DELETIONS_PAGE_SIZE) });
    const response = await this.#deletions(
      `${this.#issuer.url}${ACCOUNT_DELETIONS_PATH}?${query.toString()}`,
      {
        headers: { accept: 'application/json' },
      },
    );
    if (response.status !== 200) {
      throw await deletionsRefusal(response);
    }
    const body: unknown = await response.json().catch(() => {
      throw invalidFeed('response is not JSON');
    });
    return decodeDeletionsPage(body, after);
  }

  /**
   * Reads the feed from `after` until an empty page, awaiting `handler` for each deletion in
   * `seq` order, and resolves to the cursor to store: the `seq` of the last deletion handled, or
   * `after` when there was none.
   *
   * Delivery is at least once. On any error, including one thrown by `handler`, it rejects and
   * returns no cursor, so the caller keeps its stored cursor; `handler` must be idempotent.
   */
  async handleDeletedAccounts(after: number, handler: DeletionHandler): Promise<number> {
    let cursor = after;
    for (;;) {
      const page = await this.deletedAccounts(cursor);
      if (page.deletions.length === 0) {
        return cursor;
      }
      for (const deletion of page.deletions) {
        await handler(deletion);
      }
      cursor = page.next;
    }
  }

  #requireTargetWithin(resource: string, target: URL): void {
    const secure = target.protocol === 'https:' || this.#issuer.allowInsecureRequests;
    if (parseAddress(resource)?.origin !== target.origin || !secure) {
      throw new TargetOutsideResourceError();
    }
  }

  async #deliver(outgoing: Outgoing, tokens: Tokens): Promise<Delivery> {
    const bound = tokens.tokenType === 'DPoP';
    if (bound && this.#dpop === undefined) {
      throw new IsisError('isis: the access token is DPoP-bound but no dpopKey is configured');
    }
    const options = {
      ...requestOptions({
        transport: this.#issuer.fetch,
        allowInsecureRequests: this.#issuer.allowInsecureRequests,
      }),
      ...(bound ? { DPoP: this.#dpop } : {}),
      ...(outgoing.signal === undefined ? {} : { signal: outgoing.signal }),
    };
    try {
      const response = await oauth.protectedResourceRequest(
        tokens.accessToken,
        outgoing.method,
        outgoing.url,
        outgoing.headers,
        outgoing.body,
        options,
      );
      return { response, demandsNonce: false };
    } catch (failure) {
      if (failure instanceof oauth.WWWAuthenticateChallengeError) {
        return {
          response: failure.response,
          demandsNonce:
            this.#dpop !== undefined &&
            oauth.isDPoPNonceError(failure) &&
            failure.response.headers.has('dpop-nonce'),
        };
      }
      throw failure;
    }
  }
}

async function outgoingOf(input: string | URL | Request, init?: RequestInit): Promise<Outgoing> {
  const request = input instanceof Request ? input : undefined;
  const headers = new Headers(init?.headers ?? request?.headers);
  const body = await bodyOf(init?.body, request, headers);
  return {
    url: new URL(targetOf(input)),
    method: (init?.method ?? request?.method ?? 'GET').toUpperCase(),
    headers,
    body: body.value,
    signal: init?.signal ?? request?.signal,
    replayable: body.replayable,
  };
}

function targetOf(input: string | URL | Request): string {
  if (input instanceof Request) {
    return input.url;
  }
  return input instanceof URL ? input.href : input;
}

interface Body {
  readonly value: oauth.ProtectedResourceRequestBody;
  readonly replayable: boolean;
}

async function bodyOf(
  supplied: RequestInit['body'],
  request: Request | undefined,
  headers: Headers,
): Promise<Body> {
  if (supplied === undefined && request !== undefined) {
    return request.body === null
      ? { value: null, replayable: true }
      : { value: await request.clone().arrayBuffer(), replayable: true };
  }
  if (supplied === undefined || supplied === null) {
    return { value: null, replayable: true };
  }
  if (typeof supplied === 'string' || supplied instanceof URLSearchParams) {
    return { value: supplied, replayable: true };
  }
  if (supplied instanceof ArrayBuffer || supplied instanceof Uint8Array) {
    return { value: supplied, replayable: true };
  }
  if (supplied instanceof ReadableStream) {
    return { value: supplied, replayable: false };
  }
  const serialised = new Response(supplied);
  const contentType = serialised.headers.get('content-type');
  if (contentType !== null && !headers.has('content-type')) {
    headers.set('content-type', contentType);
  }
  return { value: await serialised.arrayBuffer(), replayable: true };
}
