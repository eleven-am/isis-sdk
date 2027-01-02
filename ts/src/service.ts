import type { ApprovalDecisionPolicy } from './approvals/model.js';
import { ApprovalClient } from './approvals/client.js';
import { ApprovalInvalidState } from './approvals/protocol.js';
import { APPLICATION_ORIGIN_SCOPE, readApplicationOrigin } from './application-origin.js';
import * as oauth from 'oauth4webapi';
import type { CryptoKeyPair } from 'oauth4webapi';
import { parseAddress } from './address.js';
import { ACCOUNT_DELETIONS_SCOPE, BUILT_IN_RESOURCE_PATH, readDeletions } from './deletions.js';
import type { DeletionHandler, DeletionsPage } from './deletions.js';
import { isConfidential } from './clientauth.js';
import type { ClientAuth } from './clientauth.js';
import { IsisError, TargetOutsideResourceError } from './errors.js';
import type { Issuer } from './issuer.js';
import { oauthClient, requestOptions } from './oauth.js';
import { streamParameters } from './streams.js';
import type { IssuedStreamTicket } from './streams.js';
import { TokenEndpoint } from './tokenendpoint.js';
import { outgoingOf } from './outgoing.js';
import type { Outgoing } from './outgoing.js';
import type { FetchLike, ResourceFetch } from './transport.js';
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

interface Delivery {
  readonly response: Response;
  readonly demandsNonce: boolean;
}

export class ServiceClient {
  readonly #issuer: Issuer;
  readonly #approvalAuth: { clientId: string; auth: ClientAuth };
  readonly #endpoint: TokenEndpoint;
  readonly #dpop: oauth.DPoPHandle | undefined;
  readonly #shape: GrantShape;
  readonly #deletions: ResourceFetch;
  readonly #origins: ResourceFetch;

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
    this.#approvalAuth = { clientId: config.clientId, auth: config.auth };
    this.#endpoint = new TokenEndpoint(issuer, config.clientId, config.auth, this.#dpop);
    this.#deletions = this.#authorizedFetch(issuer.transport, issuer.url + BUILT_IN_RESOURCE_PATH, [
      ACCOUNT_DELETIONS_SCOPE,
    ]);
    this.#origins = this.#authorizedFetch(issuer.transport, issuer.url + BUILT_IN_RESOURCE_PATH, [
      APPLICATION_ORIGIN_SCOPE,
    ]);
  }

  /** Creates a DPoP-bound approval transport requiring passkeys unless allow_codes is selected. */
  async approvals(policy: ApprovalDecisionPolicy = 'passkey_only'): Promise<ApprovalClient> {
    if (!this.#dpop)
      throw new ApprovalInvalidState('isis approvals: a persistent DPoP key is required');
    return ApprovalClient.create(this.#issuer, this.#approvalAuth, this.#dpop, policy);
  }

  tokenSource(resource: string, ...scopes: string[]): TokenSource {
    const parameters = this.#shape.parametersFor(resource);
    return new TokenSource(this.#issuer, () =>
      this.#endpoint.clientCredentials(parameters, scopes),
    );
  }

  /**
   * A `fetch` for calls to `resource` that carries a token for `scopes`. It sends through the
   * `fetch` given to the issuer as it is, with no timeout and no response cap, since the
   * resource may answer with a large or streamed body; only `deletedAccounts` goes through the
   * issuer's bounded transport.
   */
  fetch(resource: string, ...scopes: string[]): ResourceFetch {
    return this.#authorizedFetch(this.#issuer.fetch, resource, scopes);
  }

  #authorizedFetch(transport: FetchLike, resource: string, scopes: string[]): ResourceFetch {
    const source = this.tokenSource(resource, ...scopes);
    return async (input, init) => {
      const outgoing = await outgoingOf(input, init);
      this.#requireTargetWithin(resource, outgoing.url);
      const tokens = await source.token();
      const first = await this.#deliver(transport, outgoing, tokens);
      if (!first.demandsNonce || !outgoing.replayable) {
        return first.response;
      }
      await first.response.body?.cancel();
      return (await this.#deliver(transport, outgoing, tokens)).response;
    };
  }

  /** Checks an exact public application origin using the service's dedicated grant. */
  async isRegisteredApplicationOrigin(
    origin: string,
    options: { signal?: AbortSignal } = {},
  ): Promise<boolean> {
    return readApplicationOrigin(this.#origins, this.#issuer.url, origin, options.signal);
  }

  /** Request a read ticket using this service's configured Isis client authentication. */
  async streamTicket(
    resource: string,
    streamId: string,
    recipient: string,
  ): Promise<IssuedStreamTicket> {
    if (this.#issuer.profile.name !== 'isis') {
      throw new IsisError('isis: Streams tickets need the Isis profile');
    }
    return this.#endpoint.streamTicket(streamParameters(resource, streamId, recipient));
  }

  exchange(subjectToken: string, targetUri: string, ...scopes: string[]): Promise<Tokens> {
    return this.#endpoint.exchange(subjectToken, this.#shape.parametersFor(targetUri), scopes);
  }

  /**
   * Reads the page of account deletions whose `seq` is greater than `after` (0 reads from the
   * start). The service needs the `isis.account_deletions` grant in isis; the token is for the
   * built-in isis resource, kept and renewed by the client.
   *
   * Rejects with an `OAuthError` for a refusal (the challenge's code for a 401 or 403 answer,
   * such as `insufficient_scope` when the grant is missing) and with the code `invalid_response`
   * for a response that breaks the feed contract. A cursor that is not a non-negative safe
   * integer rejects with an `IsisError`. Seqs above `Number.MAX_SAFE_INTEGER` are refused as
   * `invalid_response`.
   */
  deletedAccounts(after: number): Promise<DeletionsPage> {
    return readDeletions(this.#deletions, this.#issuer.url, after);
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

  async #deliver(transport: FetchLike, outgoing: Outgoing, tokens: Tokens): Promise<Delivery> {
    const bound = tokens.tokenType === 'DPoP';
    if (bound && this.#dpop === undefined) {
      throw new IsisError('isis: the access token is DPoP-bound but no dpopKey is configured');
    }
    const options = {
      ...requestOptions({
        transport,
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
