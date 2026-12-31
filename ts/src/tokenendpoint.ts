import { decodeProtectedHeader } from 'jose';
import * as oauth from 'oauth4webapi';
import { challengeFields, parseChallenge } from './challenge.js';
import { authFor } from './clientauth.js';
import type { ClientAuth } from './clientauth.js';
import {
  InvalidTokenError,
  IsisError,
  NonceMismatchError,
  OAuthError,
  SubjectMismatchError,
} from './errors.js';
import { checkIdToken } from './idtoken.js';
import type { Issuer } from './issuer.js';
import { issuedStreamTicket } from './streams.js';
import type { IssuedStreamTicket } from './streams.js';
import { oauthClient, requestOptions } from './oauth.js';

export const GRANT_TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const TOKEN_TYPE_ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

export interface Tokens {
  readonly accessToken: string;
  readonly tokenType: string;
  readonly refreshToken?: string;
  readonly expiresAt?: Date;
  readonly scopes: readonly string[];
}

export interface AuthorizationCodeTokens {
  readonly tokens: Tokens;
  readonly idToken: string;
  readonly idClaims: oauth.IDToken;
}

interface Attempt {
  readonly client: oauth.Client;
  readonly options: oauth.TokenEndpointRequestOptions & ReturnType<typeof requestOptions>;
}

type Grant = (attempt: Attempt) => Promise<Response>;
type Reader<T> = (response: Response, client: oauth.Client) => Promise<T>;

export class TokenEndpoint {
  readonly #issuer: Issuer;
  readonly #clientId: string;
  readonly #auth: ClientAuth;
  readonly #dpop: oauth.DPoPHandle | undefined;

  constructor(
    issuer: Issuer,
    clientId: string,
    auth: ClientAuth,
    dpop: oauth.DPoPHandle | undefined,
  ) {
    const endpoint = issuer.metadata.token_endpoint;
    if (!endpoint) {
      throw new IsisError('isis: the issuer does not advertise a token_endpoint');
    }
    this.#issuer = issuer;
    this.#clientId = clientId;
    this.#auth = authFor(
      auth,
      issuer.profile,
      issuer.metadata.token_endpoint_auth_methods_supported,
      endpoint,
    );
    this.#dpop = dpop;
  }

  authorizationCode(
    callback: URLSearchParams,
    redirectUri: string,
    verifier: string,
    nonce: string,
  ): Promise<AuthorizationCodeTokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.authorizationCodeGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          callback,
          redirectUri,
          verifier,
          options,
        ),
      async (response, client) => {
        const processed = await oauth.processAuthorizationCodeResponse(
          this.#issuer.metadata,
          await this.#idTokenClient(client, response),
          response,
          { expectedNonce: nonce, requireIdToken: true },
        );
        const idClaims = oauth.getValidatedIdTokenClaims(processed);
        if (idClaims === undefined || processed.id_token === undefined) {
          throw new OAuthError('invalid_response', {
            description: 'the token response has no id_token',
          });
        }
        await checkIdToken(
          this.#issuer,
          this.#clientId,
          processed.id_token,
          processed.access_token,
          idClaims,
        );
        return { tokens: this.#tokens(processed), idToken: processed.id_token, idClaims };
      },
    );
  }

  async #idTokenClient(client: oauth.Client, response: Response): Promise<oauth.Client> {
    return { ...client, id_token_signed_response_alg: await this.#idTokenAlgorithm(response) };
  }

  async #idTokenAlgorithm(response: Response): Promise<string> {
    const { algorithms } = this.#issuer;
    const body = (await response
      .clone()
      .json()
      .catch(() => undefined)) as { id_token?: unknown } | undefined;
    const declared =
      typeof body?.id_token === 'string' ? headerAlgorithm(body.id_token) : undefined;
    return declared !== undefined && algorithms.includes(declared)
      ? declared
      : (algorithms[0] as string);
  }

  refresh(refreshToken: string, expectedSubject: string): Promise<Tokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.refreshTokenGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          refreshToken,
          options,
        ),
      async (response, client) => {
        const processed = await oauth.processRefreshTokenResponse(
          this.#issuer.metadata,
          await this.#idTokenClient(client, response),
          response,
        );
        await this.#checkRefreshedIdToken(processed, expectedSubject);
        return this.#tokens(processed);
      },
    );
  }

  async #checkRefreshedIdToken(
    response: oauth.TokenEndpointResponse,
    expectedSubject: string,
  ): Promise<void> {
    const claims = oauth.getValidatedIdTokenClaims(response);
    if (response.id_token === undefined || claims === undefined) {
      return;
    }
    await checkIdToken(
      this.#issuer,
      this.#clientId,
      response.id_token,
      response.access_token,
      claims,
    );
    if (claims.sub !== expectedSubject) {
      throw new SubjectMismatchError();
    }
  }

  clientCredentials(
    parameters: Readonly<Record<string, string>>,
    scopes: readonly string[],
  ): Promise<Tokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.clientCredentialsGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          grantParameters(parameters, scopes),
          options,
        ),
      async (response, client) =>
        this.#tokens(
          await oauth.processClientCredentialsResponse(this.#issuer.metadata, client, response),
        ),
    );
  }

  streamTicket(parameters: Readonly<Record<string, string>>): Promise<IssuedStreamTicket> {
    return this.#request(
      ({ client, options }) =>
        oauth.clientCredentialsGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          parameters,
          options,
        ),
      async (response, client) => {
        if (response.status !== 200) {
          await oauth.processGenericTokenEndpointResponse(this.#issuer.metadata, client, response);
          return issuedStreamTicket(undefined, this.#issuer.now());
        }
        // Validate the wire fields before the generic OAuth parser can normalize their types.
        const raw: unknown = await response.json().catch(() => undefined);
        return issuedStreamTicket(raw, this.#issuer.now());
      },
    );
  }

  exchange(
    subjectToken: string,
    parameters: Readonly<Record<string, string>>,
    scopes: readonly string[],
  ): Promise<Tokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.genericTokenEndpointRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          GRANT_TOKEN_EXCHANGE,
          grantParameters(
            {
              subject_token: subjectToken,
              subject_token_type: TOKEN_TYPE_ACCESS_TOKEN,
              requested_token_type: TOKEN_TYPE_ACCESS_TOKEN,
              ...parameters,
            },
            scopes,
          ),
          options,
        ),
      async (response, client) =>
        this.#tokens(
          await oauth.processGenericTokenEndpointResponse(this.#issuer.metadata, client, response),
        ),
    );
  }

  async #request<T>(grant: Grant, read: Reader<T>): Promise<T> {
    try {
      return await this.#attempt(grant, read);
    } catch (failure) {
      if (this.#dpop === undefined || !oauth.isDPoPNonceError(failure)) {
        throw tokenFailure(failure);
      }
    }
    try {
      return await this.#attempt(grant, read);
    } catch (failure) {
      throw tokenFailure(failure);
    }
  }

  async #attempt<T>(grant: Grant, read: Reader<T>): Promise<T> {
    const client = oauthClient(this.#clientId, this.#issuer);
    const options = { ...requestOptions(this.#issuer), DPoP: this.#dpop };
    return read(await grant({ client, options }), client);
  }

  #tokens(response: oauth.TokenEndpointResponse): Tokens {
    return {
      accessToken: response.access_token,
      tokenType: spelledTokenType(response.token_type),
      scopes: (response.scope ?? '').split(/\s+/).filter((scope) => scope !== ''),
      ...(response.refresh_token === undefined ? {} : { refreshToken: response.refresh_token }),
      ...(response.expires_in === undefined || response.expires_in <= 0
        ? {}
        : { expiresAt: new Date(this.#issuer.now().getTime() + response.expires_in * 1000) }),
    };
  }
}

function headerAlgorithm(token: string): string | undefined {
  try {
    return decodeProtectedHeader(token).alg;
  } catch {
    return undefined;
  }
}

function spelledTokenType(declared: string): string {
  return declared.toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer';
}

function grantParameters(
  parameters: Readonly<Record<string, string>>,
  scopes: readonly string[],
): Record<string, string> {
  return scopes.length === 0 ? parameters : { ...parameters, scope: scopes.join(' ') };
}

export function tokenFailure(failure: unknown): unknown {
  if (failure instanceof oauth.ResponseBodyError) {
    return new OAuthError(
      failure.error,
      {
        description: failure.error_description,
        status: failure.status,
        ...challengeFields(parseChallenge(failure.response.headers)),
      },
      { cause: failure },
    );
  }
  if (failure instanceof oauth.WWWAuthenticateChallengeError) {
    return challengeFailure(failure);
  }
  if (failure instanceof oauth.OperationProcessingError) {
    return processingFailure(failure);
  }
  if (failure instanceof oauth.UnsupportedOperationError && isRefusedTokenType(failure)) {
    return new OAuthError(
      'invalid_response',
      { description: failure.message, status: 200 },
      { cause: failure },
    );
  }
  return failure;
}

function isRefusedTokenType(failure: oauth.UnsupportedOperationError): boolean {
  return (failure.cause as { body?: { token_type?: unknown } } | undefined)?.body !== undefined;
}

function challengeFailure(failure: oauth.WWWAuthenticateChallengeError): OAuthError {
  const challenge = parseChallenge(failure.response.headers);
  return new OAuthError(
    challenge?.code ?? 'invalid_response',
    {
      description: challenge?.description ?? `unexpected status ${failure.response.status}`,
      status: failure.response.status,
      ...challengeFields(challenge),
    },
    { cause: failure },
  );
}

function processingFailure(failure: oauth.OperationProcessingError): Error {
  const { claim, claims } = (failure.cause ?? {}) as { claim?: string; claims?: unknown };
  switch (failure.code) {
    case oauth.JWT_TIMESTAMP_CHECK:
      return new InvalidTokenError(claim === 'exp' ? 'expired' : 'not_yet_valid', undefined, {
        cause: failure,
      });
    case oauth.JWT_CLAIM_COMPARISON:
      return claimMismatch(claim, failure);
    case oauth.INVALID_RESPONSE:
      if (claims !== undefined) {
        return new InvalidTokenError('malformed', failure.message, { cause: failure });
      }
      return invalidResponse(failure);
    default:
      return invalidResponse(failure);
  }
}

function invalidResponse(failure: Error): OAuthError {
  return new OAuthError('invalid_response', { description: failure.message }, { cause: failure });
}

function claimMismatch(claim: string | undefined, failure: Error): Error {
  switch (claim) {
    case 'nonce':
      return new NonceMismatchError();
    case 'iss':
      return new InvalidTokenError('wrong_iss', undefined, { cause: failure });
    case 'aud':
    case 'azp':
      return new InvalidTokenError('wrong_aud', undefined, { cause: failure });
    default:
      return new InvalidTokenError('malformed', failure.message, { cause: failure });
  }
}
