import * as oauth from 'oauth4webapi';
import { callerFromClaims, confirmationOf } from './caller.js';
import type { Caller } from './caller.js';
import type { ClientAuth } from './clientauth.js';
import { IntrospectionUnavailableError, InvalidTokenError, IsisError } from './errors.js';
import type { Issuer } from './issuer.js';
import { requestOptions } from './oauth.js';

export interface Introspection {
  readonly clientId: string;
  readonly auth: ClientAuth;
}

export interface Introspected {
  readonly caller: Caller;
  readonly thumbprint: string | undefined;
}

export class Introspector {
  readonly #issuer: Issuer;
  readonly #client: oauth.Client;
  readonly #auth: ClientAuth;
  readonly #resourceUri: string;

  constructor(issuer: Issuer, config: Introspection, resourceUri: string) {
    if (config.clientId === '' || (config.auth as ClientAuth | undefined) === undefined) {
      throw new IsisError('isis: introspection needs a clientId and client authentication');
    }
    if (!issuer.metadata.introspection_endpoint) {
      throw new IsisError('isis: the issuer does not advertise an introspection_endpoint');
    }
    this.#issuer = issuer;
    this.#client = { client_id: config.clientId };
    this.#auth = config.auth;
    this.#resourceUri = resourceUri;
  }

  async introspect(token: string): Promise<Introspected> {
    const response = await this.#request(token);
    if (!response.active) {
      throw new InvalidTokenError('inactive');
    }
    if (response.iss !== this.#issuer.url) {
      throw new InvalidTokenError('wrong_iss');
    }
    const audiences = Array.isArray(response.aud) ? response.aud : [response.aud];
    if (!audiences.includes(this.#resourceUri)) {
      throw new InvalidTokenError('wrong_aud');
    }
    const thumbprint = confirmationOf(response);
    requireMatchingTokenType(response.token_type, thumbprint);
    return { caller: callerFromClaims(response, 'oauth'), thumbprint };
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

function requireMatchingTokenType(tokenType: string | undefined, thumbprint: string | undefined) {
  const declaredBound = tokenType?.toLowerCase() === 'dpop';
  if (declaredBound !== (thumbprint !== undefined)) {
    throw new InvalidTokenError('malformed', 'introspection token_type and cnf disagree');
  }
}
