import { decodeProtectedHeader } from 'jose';
import * as oauth from 'oauth4webapi';
import { parseChallenge } from './challenge.js';
import { authFor } from './clientauth.js';
import type { ClientAuth } from './clientauth.js';
import { InvalidTokenError, IsisError, NonceMismatchError, OAuthError } from './errors.js';
import type { Issuer } from './issuer.js';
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
    if (!issuer.metadata.token_endpoint) {
      throw new IsisError('isis: the issuer does not advertise a token_endpoint');
    }
    this.#issuer = issuer;
    this.#clientId = clientId;
    this.#auth = authFor(
      auth,
      issuer.profile,
      issuer.metadata.token_endpoint_auth_methods_supported,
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
          { ...client, id_token_signed_response_alg: await this.#idTokenAlgorithm(response) },
          response,
          { expectedNonce: nonce, requireIdToken: true },
        );
        const idClaims = oauth.getValidatedIdTokenClaims(processed);
        if (idClaims === undefined || processed.id_token === undefined) {
          throw new OAuthError('invalid_response', {
            description: 'the token response has no id_token',
          });
        }
        return { tokens: this.#tokens(processed), idToken: processed.id_token, idClaims };
      },
    );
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

  refresh(refreshToken: string): Promise<Tokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.refreshTokenGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          refreshToken,
          options,
        ),
      async (response, client) =>
        this.#tokens(
          await oauth.processRefreshTokenResponse(this.#issuer.metadata, client, response),
        ),
    );
  }

  clientCredentials(resource: string, scopes: readonly string[]): Promise<Tokens> {
    return this.#request(
      ({ client, options }) =>
        oauth.clientCredentialsGrantRequest(
          this.#issuer.metadata,
          client,
          this.#auth,
          grantParameters({ resource }, scopes),
          options,
        ),
      async (response, client) =>
        this.#tokens(
          await oauth.processClientCredentialsResponse(this.#issuer.metadata, client, response),
        ),
    );
  }

  exchange(subjectToken: string, targetUri: string, scopes: readonly string[]): Promise<Tokens> {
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
              resource: targetUri,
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
      tokenType: response.token_type,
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

function grantParameters(
  parameters: Record<string, string>,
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
        ...challengeFields(failure.response),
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
  return failure;
}

function challengeFailure(failure: oauth.WWWAuthenticateChallengeError): OAuthError {
  const challenge = parseChallenge(failure.response.headers);
  return new OAuthError(
    challenge?.code ?? 'invalid_response',
    {
      description: challenge?.description ?? `unexpected status ${failure.response.status}`,
      status: failure.response.status,
      ...challengeFields(failure.response),
    },
    { cause: failure },
  );
}

function challengeFields(response: Response): {
  maxAgeSeconds?: number;
  acrValues?: readonly string[];
} {
  const challenge = parseChallenge(response.headers);
  if (challenge === undefined) {
    return {};
  }
  return {
    ...(challenge.maxAgeSeconds === undefined ? {} : { maxAgeSeconds: challenge.maxAgeSeconds }),
    acrValues: challenge.acrValues,
  };
}

function processingFailure(failure: oauth.OperationProcessingError): Error {
  const claim = (failure.cause as { claim?: string } | undefined)?.claim;
  switch (failure.code) {
    case oauth.JWT_TIMESTAMP_CHECK:
      return new InvalidTokenError(claim === 'exp' ? 'expired' : 'not_yet_valid', undefined, {
        cause: failure,
      });
    case oauth.JWT_CLAIM_COMPARISON:
      return claimMismatch(claim, failure);
    default:
      return new OAuthError(
        'invalid_response',
        { description: failure.message },
        { cause: failure },
      );
  }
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
