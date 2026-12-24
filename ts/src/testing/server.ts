import { base64url, errors, jwtVerify } from 'jose';
import { discover } from '../issuer.js';
import type { DiscoverOptions, Issuer } from '../issuer.js';
import type { FetchLike } from '../transport.js';
import { parseDPoPProof } from './dpop.js';
import type { DPoPProof } from './dpop.js';
import { randomId, setUnlessEmpty, TokenMint } from './mint.js';
import type { SigningAlgorithm } from './mint.js';

const ISSUER_URL = 'https://isis.test';
const SERVICE_PREFIX = 'svc_';
const DEFAULT_TOKEN_LIFETIME_SECONDS = 3600;
const ID_TOKEN_LIFETIME_SECONDS = 3600;
const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const GRANT_TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

export interface FakeClient {
  readonly id: string;
  readonly secret?: string;
  readonly publicKey?: CryptoKey;
  readonly public?: boolean;
  readonly redirectUri?: string;
}

export interface FakeLogin {
  readonly subject: string;
  readonly sessionId: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly name?: string;
  readonly givenName?: string;
  readonly familyName?: string;
  readonly groups?: readonly string[];
  readonly nonce?: string;
  readonly amr?: readonly string[];
}

export interface TokenRequest {
  readonly form: URLSearchParams;
  readonly headers: Headers;
  readonly assertionId?: string;
  readonly dpop?: DPoPProof;
}

export interface FakeIssuerOptions {
  readonly now?: () => Date;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly issuerPath?: string;
  readonly withoutSessionId?: boolean;
  readonly nullSessionId?: boolean;
  readonly omitEndSession?: boolean;
  readonly withoutTokenEndpoint?: boolean;
}

type Introspect = (token: string) => Record<string, unknown>;

interface Authorization {
  readonly client: FakeClient;
  readonly login: FakeLogin;
  readonly nonce: string;
  readonly challenge: string;
  readonly redirectUri: string;
  readonly scope: string;
}

interface Grant {
  readonly access: string;
  readonly refresh?: string;
  readonly idToken?: string;
  readonly scope?: string;
  readonly thumbprint?: string;
}

interface Recording {
  form: URLSearchParams;
  headers: Headers;
  assertionId?: string;
  dpop?: DPoPProof;
}

type Authentication = { readonly client: FakeClient } | { readonly failure: string };

export class FakeIssuer extends TokenMint {
  readonly fetch: FetchLike = (input, init) => {
    if (this.#closed) {
      return Promise.reject(new TypeError('connection refused'));
    }
    return this.#route(new Request(input, init));
  };

  readonly #clients = new Map<string, FakeClient>();
  readonly #codes = new Map<string, Authorization>();
  readonly #refreshTokens = new Map<string, Authorization>();
  readonly #seenAssertions = new Set<string>();
  readonly #recorded: Recording[] = [];
  #jwksFetches = 0;
  #closed = false;
  #lifetimeSeconds = DEFAULT_TOKEN_LIFETIME_SECONDS;
  #dpopNonce = '';
  #omitIssuer = false;
  readonly #withoutSessionId: boolean;
  readonly #nullSessionId: boolean;
  readonly #omitEndSession: boolean;
  readonly #withoutTokenEndpoint: boolean;
  #inspect: Introspect = () => ({ active: false });

  static async create(options: FakeIssuerOptions = {}): Promise<FakeIssuer> {
    const fake = new FakeIssuer(ISSUER_URL + (options.issuerPath ?? ''), options);
    await fake.rotateKey();
    return fake;
  }

  private constructor(url: string, options: FakeIssuerOptions) {
    super(url, options.now ?? (() => new Date()), options.signingAlgorithm);
    this.#withoutSessionId = options.withoutSessionId ?? false;
    this.#nullSessionId = options.nullSessionId ?? false;
    this.#omitEndSession = options.omitEndSession ?? false;
    this.#withoutTokenEndpoint = options.withoutTokenEndpoint ?? false;
  }

  get jwksFetches(): number {
    return this.#jwksFetches;
  }

  get requests(): readonly TokenRequest[] {
    return [...this.#recorded];
  }

  connect(options: DiscoverOptions = {}): Promise<Issuer> {
    return discover(this.url, { fetch: this.fetch, now: this.now, ...options });
  }

  close(): void {
    this.#closed = true;
  }

  registerClient(client: FakeClient): void {
    this.#clients.set(client.id, client);
  }

  setTokenLifetime(seconds: number): void {
    this.#lifetimeSeconds = seconds;
  }

  requireDPoPNonce(nonce: string): void {
    this.#dpopNonce = nonce;
  }

  omitIssuerParameter(): void {
    this.#omitIssuer = true;
  }

  setIntrospection(inspect: Introspect): void {
    this.#inspect = inspect;
  }

  authorize(location: string, login: FakeLogin): string {
    const query = new URL(location).searchParams;
    const client = this.#clients.get(query.get('client_id') ?? '');
    if (client?.redirectUri === undefined || client.redirectUri !== query.get('redirect_uri')) {
      throw new Error(`authorization request for unregistered client or redirect: ${location}`);
    }
    const code = randomId();
    this.#codes.set(code, {
      client,
      login,
      nonce: login.nonce ?? query.get('nonce') ?? '',
      challenge: query.get('code_challenge') ?? '',
      redirectUri: client.redirectUri,
      scope: query.get('scope') ?? '',
    });
    const callback = new URL(client.redirectUri);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state') ?? '');
    if (!this.#omitIssuer) {
      callback.searchParams.set('iss', this.url);
    }
    return callback.toString();
  }

  async #route(request: Request): Promise<Response> {
    const prefix = new URL(this.url).pathname.replace(/\/$/, '');
    const { pathname } = new URL(request.url);
    const route = pathname.startsWith(prefix) ? pathname.slice(prefix.length) : '';
    switch (`${request.method} ${route}`) {
      case 'GET /.well-known/openid-configuration':
        return jsonResponse(200, this.#discovery());
      case 'GET /.well-known/jwks.json':
        this.#jwksFetches++;
        return jsonResponse(200, { keys: await this.publishedKeys() });
      case 'POST /oauth2/token':
        return this.#tokenEndpoint(request);
      case 'POST /oauth2/introspect':
        return this.#introspectionEndpoint(request);
      default:
        return new Response('not found', { status: 404 });
    }
  }

  #discovery(): Record<string, unknown> {
    const base = this.url.replace(/\/$/, '');
    return {
      issuer: this.url,
      authorization_endpoint: `${base}/oauth2/authorize`,
      ...(this.#withoutTokenEndpoint ? {} : { token_endpoint: `${base}/oauth2/token` }),
      introspection_endpoint: `${base}/oauth2/introspect`,
      ...(this.#omitEndSession ? {} : { end_session_endpoint: `${base}/oauth2/logout` }),
      jwks_uri: `${base}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: [this.algorithm],
      authorization_response_iss_parameter_supported: !this.#omitIssuer,
    };
  }

  async #tokenEndpoint(request: Request): Promise<Response> {
    const recording: Recording = {
      form: new URLSearchParams(await request.text()),
      headers: new Headers(request.headers),
    };
    try {
      const authentication = await this.#authenticate(request, recording);
      if ('failure' in authentication) {
        return oauthError(401, 'invalid_client', authentication.failure);
      }
      if (
        authentication.client.public &&
        recording.form.get('grant_type') === 'client_credentials'
      ) {
        return oauthError(
          400,
          'unauthorized_client',
          'client credentials need a confidential client',
        );
      }
      const proof = await this.#checkProof(request, recording);
      if (proof instanceof Response) {
        return proof;
      }
      return await this.#issue(recording.form, authentication.client, proof.thumbprint);
    } finally {
      this.#recorded.push(recording);
    }
  }

  async #introspectionEndpoint(request: Request): Promise<Response> {
    const recording: Recording = {
      form: new URLSearchParams(await request.text()),
      headers: new Headers(request.headers),
    };
    const authentication = await this.#authenticate(request, recording);
    if ('failure' in authentication) {
      return oauthError(401, 'invalid_client', authentication.failure);
    }
    if (authentication.client.public) {
      return oauthError(401, 'invalid_client', 'introspection needs a confidential client');
    }
    this.#recorded.push(recording);
    return jsonResponse(200, this.#inspect(recording.form.get('token') ?? ''));
  }

  async #authenticate(request: Request, recording: Recording): Promise<Authentication> {
    const basic = basicCredentials(request.headers.get('authorization'));
    const clientId = basic?.id ?? recording.form.get('client_id') ?? '';
    const client = this.#clients.get(clientId);
    if (client === undefined) {
      return { failure: 'unknown client' };
    }
    if (client.public) {
      return basic === undefined && !recording.form.has('client_assertion')
        ? { client }
        : { failure: 'a public client must not authenticate' };
    }
    if (basic !== undefined) {
      const matches = basic.secret !== '' && basic.secret === client.secret;
      return matches ? { client } : { failure: 'wrong secret' };
    }
    const failure = await this.#checkAssertion(client, recording);
    return failure === undefined ? { client } : { failure };
  }

  async #checkAssertion(client: FakeClient, recording: Recording): Promise<string | undefined> {
    const assertion = recording.form.get('client_assertion') ?? '';
    if (
      assertion === '' ||
      recording.form.get('client_assertion_type') !== CLIENT_ASSERTION_TYPE ||
      client.publicKey === undefined
    ) {
      return 'no client authentication';
    }
    let claims;
    try {
      ({ payload: claims } = await jwtVerify(assertion, client.publicKey, {
        algorithms: ['RS256', 'ES256'],
        issuer: client.id,
        subject: client.id,
        audience: this.url,
        clockTolerance: 1,
        currentDate: this.now(),
      }));
    } catch (failure) {
      return assertionFailure(failure);
    }
    if (claims.jti === undefined || claims.jti === '') {
      return 'client assertion claims';
    }
    if (this.#seenAssertions.has(claims.jti)) {
      return 'client assertion replayed';
    }
    this.#seenAssertions.add(claims.jti);
    recording.assertionId = claims.jti;
    return undefined;
  }

  async #checkProof(
    request: Request,
    recording: Recording,
  ): Promise<Response | { thumbprint: string | undefined }> {
    const header = request.headers.get('dpop');
    if (header === null || header === '') {
      return { thumbprint: undefined };
    }
    const proof = await parseDPoPProof(header).catch(() => undefined);
    if (
      proof?.method !== request.method ||
      proof.url !== new URL(this.url).origin + new URL(request.url).pathname
    ) {
      return oauthError(400, 'invalid_dpop_proof', 'proof refused');
    }
    recording.dpop = proof;
    if (this.#dpopNonce !== '' && proof.nonce !== this.#dpopNonce) {
      return oauthError(400, 'use_dpop_nonce', 'a server-provided nonce is required', {
        'dpop-nonce': this.#dpopNonce,
      });
    }
    return { thumbprint: proof.thumbprint };
  }

  async #issue(
    form: URLSearchParams,
    client: FakeClient,
    thumbprint: string | undefined,
  ): Promise<Response> {
    switch (form.get('grant_type')) {
      case 'authorization_code':
        return this.#issueForCode(form, client);
      case 'refresh_token':
        return this.#issueForRefresh(form, client);
      case 'client_credentials':
        return this.#respond({
          access: await this.#serviceToken(form, client, undefined, thumbprint),
          scope: form.get('scope') ?? '',
          thumbprint,
        });
      case GRANT_TOKEN_EXCHANGE:
        return this.#respond({
          access: await this.#serviceToken(form, client, client.id, thumbprint),
          scope: form.get('scope') ?? '',
          thumbprint,
        });
      default:
        return oauthError(400, 'unsupported_grant_type', '');
    }
  }

  #serviceToken(
    form: URLSearchParams,
    client: FakeClient,
    actor: string | undefined,
    thumbprint: string | undefined,
  ): Promise<string> {
    const claims: Record<string, unknown> = {
      ...this.standardClaims(form.get('resource') ?? '', this.#lifetimeSeconds),
      sub: client.id.startsWith(SERVICE_PREFIX)
        ? client.id.slice(SERVICE_PREFIX.length)
        : client.id,
      client_id: client.id,
      subject_type: 'service',
      scope: form.get('scope') ?? '',
      groups: [],
    };
    if (actor !== undefined) {
      claims.sub = `subject-of-${form.get('subject_token') ?? ''}`;
      claims.subject_type = 'user';
      claims.act = { sub: actor };
    }
    if (thumbprint !== undefined) {
      claims.cnf = { jkt: thumbprint };
    }
    return this.sign('at+jwt', claims);
  }

  async #issueForCode(form: URLSearchParams, client: FakeClient): Promise<Response> {
    const code = form.get('code') ?? '';
    const granted = this.#codes.get(code);
    this.#codes.delete(code);
    const verifier = new TextEncoder().encode(form.get('code_verifier') ?? '');
    const challenge = base64url.encode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', verifier)),
    );
    if (
      granted?.client.id !== client.id ||
      granted.redirectUri !== form.get('redirect_uri') ||
      granted.challenge !== challenge
    ) {
      return oauthError(400, 'invalid_grant', 'code refused');
    }
    const access = `access-${randomId()}`;
    return this.#respond({
      access,
      refresh: this.#rememberRefresh(granted),
      idToken: await this.#idToken(granted, access),
      scope: granted.scope,
    });
  }

  #issueForRefresh(form: URLSearchParams, client: FakeClient): Response {
    const token = form.get('refresh_token') ?? '';
    const granted = this.#refreshTokens.get(token);
    this.#refreshTokens.delete(token);
    if (granted?.client.id !== client.id) {
      return oauthError(400, 'invalid_grant', 'refresh token refused');
    }
    return this.#respond({
      access: `access-${randomId()}`,
      refresh: this.#rememberRefresh(granted),
      scope: granted.scope,
    });
  }

  #rememberRefresh(granted: Authorization): string {
    const token = `refresh-${randomId()}`;
    this.#refreshTokens.set(token, granted);
    return token;
  }

  async #idToken(granted: Authorization, accessToken: string): Promise<string> {
    const { login } = granted;
    const scopes = granted.scope.split(/\s+/);
    const claims: Record<string, unknown> = {
      ...this.standardClaims(granted.client.id, ID_TOKEN_LIFETIME_SECONDS),
      sub: login.subject,
      ...(this.#withoutSessionId ? {} : { sid: this.#nullSessionId ? null : login.sessionId }),
      nonce: granted.nonce,
    };
    if (scopes.includes('profile')) {
      setUnlessEmpty(claims, 'name', login.name);
      setUnlessEmpty(claims, 'given_name', login.givenName);
      setUnlessEmpty(claims, 'family_name', login.familyName);
    }
    if (scopes.includes('email') && login.email !== undefined && login.email !== '') {
      claims.email = login.email;
      claims.email_verified = login.emailVerified ?? false;
    }
    if (scopes.includes('groups')) {
      claims.groups = [...(login.groups ?? [])];
    }
    if (login.amr !== undefined && login.amr.length > 0) {
      claims.amr = [...login.amr];
    }
    const digest = new Uint8Array(
      await crypto.subtle.digest(
        this.algorithm === 'EdDSA' ? 'SHA-512' : 'SHA-256',
        new TextEncoder().encode(accessToken),
      ),
    );
    claims.at_hash = base64url.encode(digest.slice(0, digest.length / 2));
    return this.sign('JWT', claims);
  }

  #respond(grant: Grant): Response {
    return jsonResponse(200, {
      access_token: grant.access,
      token_type: grant.thumbprint === undefined ? 'Bearer' : 'DPoP',
      expires_in: this.#lifetimeSeconds,
      ...(grant.refresh === undefined ? {} : { refresh_token: grant.refresh }),
      ...(grant.idToken === undefined ? {} : { id_token: grant.idToken }),
      ...(grant.scope === undefined || grant.scope === '' ? {} : { scope: grant.scope }),
    });
  }
}

function basicCredentials(
  authorization: string | null,
): { id: string; secret: string } | undefined {
  const [scheme, encoded] = (authorization ?? '').split(' ');
  if (scheme?.toLowerCase() !== 'basic' || encoded === undefined) {
    return undefined;
  }
  const decoded = atob(encoded);
  const separator = decoded.indexOf(':');
  if (separator === -1) {
    return undefined;
  }
  return {
    id: formDecode(decoded.slice(0, separator)),
    secret: formDecode(decoded.slice(separator + 1)),
  };
}

function formDecode(value: string): string {
  return decodeURIComponent(value.replaceAll('+', ' '));
}

function assertionFailure(failure: unknown): string {
  if (failure instanceof errors.JWSSignatureVerificationFailed) {
    return 'client assertion signature';
  }
  if (failure instanceof errors.JWTClaimValidationFailed || failure instanceof errors.JWTExpired) {
    return 'client assertion claims';
  }
  return 'unreadable client assertion';
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });
}

function oauthError(
  status: number,
  code: string,
  description: string,
  headers: Record<string, string> = {},
): Response {
  return jsonResponse(status, { error: code, error_description: description }, headers);
}
