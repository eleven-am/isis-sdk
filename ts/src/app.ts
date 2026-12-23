import * as oauth from 'oauth4webapi';
import { callerFromClaims } from './caller.js';
import type { Caller } from './caller.js';
import type { ClientAuth } from './clientauth.js';
import {
  InvalidAcrValuesError,
  InvalidReturnToError,
  InvalidTokenError,
  EndSessionUnavailableError,
  IsisError,
  IssuerMismatchError,
  OAuthError,
  ReservedParameterError,
  StateMismatchError,
} from './errors.js';
import {
  clearedFlowCookie,
  FlowSealer,
  flowCookie,
  flowCookieValue,
  sameSecret,
} from './flowcookie.js';
import type { Flow } from './flowcookie.js';
import { checkAuthentication } from './idtoken.js';
import type { Issuer } from './issuer.js';
import { backChannelLogout } from './logout.js';
import type { LogoutHandler } from './logout.js';
import { oauthClient } from './oauth.js';
import { TokenEndpoint } from './tokenendpoint.js';
import type { AuthorizationCodeTokens, Tokens } from './tokenendpoint.js';
import { fetchUserInfo } from './userinfo.js';
import type { UserInfo } from './userinfo.js';

const OPENID_SCOPE = 'openid';
const MAX_RETURN_TO_BYTES = 2048;
const MAX_ACR_VALUES_BYTES = 256;
const RESERVED_PARAMETERS: ReadonlySet<string> = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'prompt',
  'max_age',
  'acr_values',
  'request',
  'request_uri',
  'response_mode',
]);

export interface HeaderSink {
  append(name: string, value: string): void;
}

export interface AppConfig {
  readonly clientId: string;
  readonly auth: ClientAuth;
  readonly redirectUrl: string;
  readonly scopes?: readonly string[];
  readonly stateKey: Uint8Array;
}

export interface SignInOptions {
  readonly returnTo?: string;
  readonly prompt?: string;
  readonly maxAgeSeconds?: number;
  readonly acrValues?: readonly string[];
  readonly parameters?: Readonly<Record<string, string>>;
}

export interface SignedIn {
  readonly caller: Caller;
  readonly tokens: Tokens;
  readonly idToken: string;
  readonly scopes: readonly string[];
  readonly sessionId?: string;
  readonly returnTo: string;
}

export class App {
  readonly #issuer: Issuer;
  readonly #clientId: string;
  readonly #redirectUrl: string;
  readonly #authorizationEndpoint: string;
  readonly #scopes: readonly string[];
  readonly #sealer: FlowSealer;
  readonly #endpoint: TokenEndpoint;

  constructor(issuer: Issuer, config: AppConfig) {
    if (config.clientId === '' || config.redirectUrl === '') {
      throw new IsisError('isis: clientId and redirectUrl are required');
    }
    if ((config.auth as ClientAuth | undefined) === undefined) {
      throw new IsisError('isis: client authentication is required');
    }
    if (!issuer.openIdConnect) {
      throw new IsisError('isis: sign-in needs an OpenID Connect discovery document');
    }
    const authorizationEndpoint = issuer.metadata.authorization_endpoint;
    if (!authorizationEndpoint) {
      throw new IsisError('isis: discovery document has no authorization_endpoint');
    }
    this.#issuer = issuer;
    this.#clientId = config.clientId;
    this.#redirectUrl = config.redirectUrl;
    this.#authorizationEndpoint = authorizationEndpoint;
    this.#scopes = withOpenId(config.scopes ?? []);
    this.#sealer = new FlowSealer(config.stateKey);
    this.#endpoint = new TokenEndpoint(issuer, config.clientId, config.auth, undefined);
  }

  async signIn(response: HeaderSink, options: SignInOptions = {}): Promise<string> {
    const returnTo = options.returnTo ?? '';
    if (utf8Length(returnTo) > MAX_RETURN_TO_BYTES || !isLocalPath(returnTo)) {
      throw new InvalidReturnToError();
    }
    if (utf8Length(options.acrValues?.join(' ') ?? '') > MAX_ACR_VALUES_BYTES) {
      throw new InvalidAcrValuesError();
    }
    requireExtensionParameters(options.parameters ?? {});
    const flow: Flow = {
      state: oauth.generateRandomState(),
      nonce: oauth.generateRandomNonce(),
      verifier: oauth.generateRandomCodeVerifier(),
      returnTo,
      ...requestedAuthentication(options),
    };
    const sealed = await this.#sealer.seal(flow, this.#issuer.now());
    response.append('set-cookie', flowCookie(sealed));
    return this.#authorizationUrl(
      flow,
      options,
      await oauth.calculatePKCECodeChallenge(flow.verifier),
    );
  }

  async complete(callback: Request, response: HeaderSink): Promise<SignedIn> {
    const cookie = flowCookieValue(callback.headers.get('cookie') ?? undefined);
    const flow = await this.#sealer.open(cookie, this.#issuer.now());
    const parameters = new URL(callback.url).searchParams;
    if (!sameSecret(parameters.get('state') ?? '', flow.state)) {
      throw new StateMismatchError();
    }
    response.append('set-cookie', clearedFlowCookie());
    const authorized = this.#authorizationResponse(parameters, flow);
    const result = await this.#endpoint.authorizationCode(
      authorized,
      this.#redirectUrl,
      flow.verifier,
      flow.nonce,
    );
    return this.#signedIn(result, flow);
  }

  /**
   * Exchanges a refresh token for rotated tokens. `expectedSubject` is the subject of the
   * sign-in being refreshed, normally `signedIn.caller.subject`. A returned ID token is
   * verified like the sign-in one, without the nonce, `maxAgeSeconds` and `acrValues`
   * checks, and its `sub` must equal `expectedSubject` (OpenID Connect Core section 12.2);
   * otherwise this rejects with `SubjectMismatchError` and returns no tokens. An answer
   * without an ID token is accepted. An empty refresh token or expected subject rejects
   * with `IsisError`.
   */
  async refresh(refreshToken: string, expectedSubject: string): Promise<Tokens> {
    if (refreshToken === '' || expectedSubject === '') {
      throw new IsisError('isis: a refresh token and the expected subject are required');
    }
    const refreshed = await this.#endpoint.refresh(refreshToken, expectedSubject);
    return refreshed.refreshToken === undefined ? { ...refreshed, refreshToken } : refreshed;
  }

  userInfo(accessToken: string, expectedSubject: string): Promise<UserInfo> {
    return fetchUserInfo(this.#issuer, this.#clientId, accessToken, expectedSubject);
  }

  signOutUrl(idToken: string, postLogoutUri: string, state: string): string {
    const endpoint = this.#issuer.metadata.end_session_endpoint;
    if (typeof endpoint !== 'string' || endpoint === '') {
      throw new EndSessionUnavailableError();
    }
    const location = new URL(endpoint);
    location.searchParams.set('client_id', this.#clientId);
    for (const [name, value] of [
      ['id_token_hint', idToken],
      ['post_logout_redirect_uri', postLogoutUri],
      ['state', state],
    ] as const) {
      if (value !== '') {
        location.searchParams.set(name, value);
      }
    }
    return location.href;
  }

  backChannelLogout(handle: LogoutHandler): (request: Request) => Promise<Response> {
    return backChannelLogout(this.#issuer, this.#clientId, handle);
  }

  #authorizationUrl(flow: Flow, options: SignInOptions, challenge: string): string {
    const location = new URL(this.#authorizationEndpoint);
    const query = location.searchParams;
    for (const [name, value] of Object.entries(options.parameters ?? {})) {
      query.set(name, value);
    }
    query.set('response_type', 'code');
    query.set('client_id', this.#clientId);
    query.set('redirect_uri', this.#redirectUrl);
    query.set('scope', this.#scopes.join(' '));
    query.set('state', flow.state);
    query.set('nonce', flow.nonce);
    query.set('code_challenge', challenge);
    query.set('code_challenge_method', 'S256');
    if (options.prompt !== undefined && options.prompt !== '') {
      query.set('prompt', options.prompt);
    }
    if (flow.maxAgeSeconds !== undefined) {
      query.set('max_age', String(flow.maxAgeSeconds));
    }
    if (flow.acrValues !== undefined) {
      query.set('acr_values', flow.acrValues.join(' '));
    }
    return location.href;
  }

  #checkIssuerParameter(parameters: URLSearchParams): void {
    const reported = parameters.get('iss');
    if (reported === null) {
      if (this.#issuer.metadata.authorization_response_iss_parameter_supported === true) {
        throw new IssuerMismatchError('the authorization response has no iss parameter');
      }
      return;
    }
    if (reported !== this.#issuer.url) {
      throw new IssuerMismatchError('the authorization response names another issuer');
    }
  }

  #authorizationResponse(parameters: URLSearchParams, flow: Flow): URLSearchParams {
    this.#checkIssuerParameter(parameters);
    let validated: URLSearchParams;
    try {
      validated = oauth.validateAuthResponse(
        this.#issuer.metadata,
        oauthClient(this.#clientId, this.#issuer),
        parameters,
        flow.state,
      );
    } catch (failure) {
      throw authorizationFailure(failure);
    }
    if (!validated.get('code')) {
      throw new OAuthError('invalid_response', {
        description: 'the authorization response has no code',
      });
    }
    return validated;
  }

  #signedIn(result: AuthorizationCodeTokens, flow: Flow): SignedIn {
    const { tokens, idToken, idClaims } = result;
    const identity = Object.fromEntries(
      Object.entries(idClaims).filter(([name]) => !['scope', 'scp', 'exp'].includes(name)),
    );
    const caller = callerFromClaims(
      { ...identity, credential: 'session', subject_type: 'user', client_id: this.#clientId },
      this.#issuer.profile,
      'session',
      idClaims,
    );
    const sessionId = this.#sessionIdOf(idClaims);
    checkAuthentication(this.#issuer, idClaims, flow);
    return {
      caller,
      tokens,
      idToken,
      scopes: tokens.scopes,
      ...(sessionId === undefined ? {} : { sessionId }),
      returnTo: flow.returnTo,
    };
  }

  #sessionIdOf(idClaims: oauth.IDToken): string | undefined {
    const { sid } = idClaims;
    const required = this.#issuer.profile.requiresSessionId();
    if (typeof sid === 'string' && !(required && sid === '')) {
      return sid;
    }
    if ((sid === undefined || sid === null) && !required) {
      return undefined;
    }
    throw new InvalidTokenError('malformed', 'sid must be a non-empty string');
  }
}

function requireExtensionParameters(parameters: Readonly<Record<string, string>>): void {
  for (const name of Object.keys(parameters)) {
    if (name === '' || RESERVED_PARAMETERS.has(name)) {
      throw new ReservedParameterError(name);
    }
  }
}

function requestedAuthentication(options: SignInOptions) {
  const { maxAgeSeconds, acrValues } = options;
  return {
    ...(maxAgeSeconds !== undefined && maxAgeSeconds > 0
      ? { maxAgeSeconds: Math.max(1, Math.floor(maxAgeSeconds)) }
      : {}),
    ...(acrValues !== undefined && acrValues.length > 0 ? { acrValues } : {}),
  };
}

function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

function withOpenId(scopes: readonly string[]): readonly string[] {
  return scopes.includes(OPENID_SCOPE) ? [...scopes] : [OPENID_SCOPE, ...scopes];
}

function authorizationFailure(failure: unknown): unknown {
  if (failure instanceof oauth.AuthorizationResponseError) {
    return new OAuthError(
      failure.error,
      { description: failure.error_description },
      { cause: failure },
    );
  }
  if (
    failure instanceof oauth.OperationProcessingError ||
    failure instanceof oauth.UnsupportedOperationError
  ) {
    return new OAuthError('invalid_response', { description: failure.message }, { cause: failure });
  }
  return failure;
}

export function isLocalPath(path: string): boolean {
  if (path === '') {
    return true;
  }
  if (hasControlOrBackslash(path) || !path.startsWith('/') || path.startsWith('//')) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(path.split(/[?#]/, 1)[0] ?? '');
    return !decoded.startsWith('//');
  } catch {
    return false;
  }
}

function hasControlOrBackslash(path: string): boolean {
  for (let index = 0; index < path.length; index++) {
    const code = path.charCodeAt(index);
    if (code < 0x20 || code === 0x7f || code === 0x5c) {
      return true;
    }
  }
  return false;
}
