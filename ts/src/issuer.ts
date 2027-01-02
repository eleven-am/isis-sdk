import * as oauth from 'oauth4webapi';
import { App } from './app.js';
import type { AppConfig } from './app.js';
import { parseAddress } from './address.js';
import { Gate } from './gate.js';
import { GateChecks } from './gatechecks.js';
import type { GateOptions } from './gatechecks.js';
import { IssuerMismatchError, IsisError } from './errors.js';
import {
  DEFAULT_KEY_EXPIRY_MS,
  DEFAULT_KEY_MAX_AGE_MS,
  DEFAULT_KEY_REFETCH_INTERVAL_MS,
  KeySet,
} from './keyset.js';
import { requestOptions } from './oauth.js';
import { clockedReplayStore, processReplays } from './replay.js';
import type { ReplayStore } from './replay.js';
import { Resource } from './resource.js';
import { ServiceClient } from './service.js';
import type { ServiceConfig } from './service.js';
import type { ResourceConfig } from './resource.js';
import { createTransport, DEFAULT_TIMEOUT_MS } from './transport.js';
import type { FetchLike } from './transport.js';
import { TypedVerifier } from './jwt.js';
import { PROFILE_ISIS, Profile } from './profile.js';
import type { VerifierContext } from './jwt.js';

export interface IssuerOptions {
  readonly fetch?: FetchLike;
  readonly timeoutMs?: number;
  /** Clock tolerance in seconds from zero to 30 inclusive. Defaults to 30. */
  readonly leewaySeconds?: number;
  readonly now?: () => Date;
  readonly keyMaxAgeMs?: number;
  readonly keyExpiryMs?: number;
  readonly keyRefetchIntervalMs?: number;
  readonly allowInsecureRequests?: boolean;
  readonly profile?: Profile;
  readonly replayStore?: ReplayStore;
}

export type DiscoverOptions = IssuerOptions;

export interface IssuerMetadata {
  readonly issuer: string;
  readonly jwksUri: string;
  readonly tokenEndpoint?: string;
  readonly backchannelEndpoint?: string;
  readonly backchannelDeliveryModes?: readonly string[];
  readonly introspectionEndpoint?: string;
  readonly authorizationEndpoint?: string;
  readonly endSessionEndpoint?: string;
  readonly userInfoEndpoint?: string;
  readonly issuerParameter?: boolean;
  readonly signingAlgorithms?: readonly string[];
  readonly tokenEndpointAuthMethods?: readonly string[];
  readonly introspectionEndpointAuthMethods?: readonly string[];
}

const MAX_LEEWAY_SECONDS = 30;
const DEFAULT_LEEWAY_SECONDS = MAX_LEEWAY_SECONDS;

export class Issuer implements VerifierContext {
  readonly url: string;
  readonly algorithms: readonly string[];
  readonly openIdConnect: boolean;
  readonly profile: Profile;
  readonly metadata: oauth.AuthorizationServer;
  readonly transport: FetchLike;
  readonly fetch: FetchLike;
  readonly keys: KeySet;
  readonly leewaySeconds: number;
  readonly allowInsecureRequests: boolean;
  readonly replayStore: ReplayStore;
  readonly #clock: () => Date;

  constructor(parts: {
    url: string;
    profile: Profile;
    metadata: oauth.AuthorizationServer;
    transport: FetchLike;
    fetch: FetchLike;
    keys: KeySet;
    leewaySeconds: number;
    clock: () => Date;
    allowInsecureRequests: boolean;
    replayStore: ReplayStore;
    algorithms: readonly string[];
    openIdConnect: boolean;
  }) {
    this.url = parts.url;
    this.algorithms = parts.algorithms;
    this.openIdConnect = parts.openIdConnect;
    this.profile = parts.profile;
    this.metadata = parts.metadata;
    this.transport = parts.transport;
    this.fetch = parts.fetch;
    this.keys = parts.keys;
    this.leewaySeconds = parts.leewaySeconds;
    this.allowInsecureRequests = parts.allowInsecureRequests;
    this.replayStore = parts.replayStore;
    this.#clock = parts.clock;
  }

  now(): Date {
    return this.#clock();
  }

  ready(): Promise<void> {
    return this.keys.ready();
  }

  gate(audience: string, options: GateOptions = {}): Gate {
    const assertion = this.profile.requireAssertion();
    return new Gate(
      new TypedVerifier(this, this.profile.gateAudience(audience), assertion.type),
      this.profile,
      assertion.header,
      new GateChecks(options),
      { origin: parseAddress(audience)?.origin, issuer: this.url, replays: this.replayStore },
    );
  }

  resource(config: ResourceConfig): Resource {
    return new Resource(this, config);
  }

  app(config: AppConfig): App {
    return new App(this, config);
  }

  service(config: ServiceConfig): ServiceClient {
    return new ServiceClient(this, config);
  }
}

export function createIssuer(metadata: IssuerMetadata, options: IssuerOptions = {}): Issuer {
  return issuerFrom(metadata, options, true);
}

function issuerFrom(
  metadata: IssuerMetadata,
  options: IssuerOptions,
  openIdConnect: boolean,
): Issuer {
  const settings = resolveSettings(options);
  const url = metadata.issuer;
  requireValue(url, 'issuer');
  requireValue(metadata.jwksUri, 'jwksUri');
  requireIssuerIdentifier(url, settings);
  requireSecureEndpoints(metadata, settings.allowInsecureRequests);
  const transport = createTransport({ fetch: settings.fetch, timeoutMs: settings.timeoutMs });
  const algorithms = settings.profile.signingAlgorithms(metadata.signingAlgorithms);
  return new Issuer({
    algorithms,
    openIdConnect,
    url,
    profile: settings.profile,
    metadata: authorizationServer(url, metadata),
    transport,
    fetch: settings.fetch,
    keys: new KeySet({
      uri: metadata.jwksUri,
      transport,
      maxAgeMs: settings.keyMaxAgeMs,
      expiryMs: settings.keyExpiryMs,
      refetchIntervalMs: settings.keyRefetchIntervalMs,
    }),
    leewaySeconds: settings.leewaySeconds,
    clock: settings.now,
    allowInsecureRequests: settings.allowInsecureRequests,
    replayStore: settings.replayStore ?? clockedReplayStore(processReplays, settings.now),
  });
}

export async function discover(issuerUrl: string, options: DiscoverOptions = {}): Promise<Issuer> {
  const settings = resolveSettings(options);
  const url = issuerUrl;
  requireSecure(url, settings.allowInsecureRequests, 'the issuer URL');
  const transport = createTransport({ fetch: settings.fetch, timeoutMs: settings.timeoutMs });
  const { document, openIdConnect } = await discoverMetadata(url, transport, settings);
  return issuerFrom(
    {
      issuer: url,
      jwksUri: document.jwks_uri ?? '',
      ...optional('tokenEndpoint', document.token_endpoint),
      ...optional('backchannelEndpoint', document.backchannel_authentication_endpoint),
      ...optional('backchannelDeliveryModes', document.backchannel_token_delivery_modes_supported),
      ...optional('introspectionEndpoint', document.introspection_endpoint),
      ...optional('authorizationEndpoint', document.authorization_endpoint),
      ...optional('endSessionEndpoint', document.end_session_endpoint),
      ...optional('userInfoEndpoint', document.userinfo_endpoint),
      ...optional('issuerParameter', document.authorization_response_iss_parameter_supported),
      ...optional('signingAlgorithms', document.id_token_signing_alg_values_supported),
      ...optional('tokenEndpointAuthMethods', document.token_endpoint_auth_methods_supported),
      ...optional(
        'introspectionEndpointAuthMethods',
        document.introspection_endpoint_auth_methods_supported,
      ),
    },
    options,
    openIdConnect,
  );
}

function authorizationServer(url: string, metadata: IssuerMetadata): oauth.AuthorizationServer {
  return {
    ...optional(
      'token_endpoint_auth_methods_supported',
      metadata.tokenEndpointAuthMethods?.slice(),
    ),
    ...optional(
      'introspection_endpoint_auth_methods_supported',
      metadata.introspectionEndpointAuthMethods?.slice(),
    ),
    issuer: url,
    jwks_uri: metadata.jwksUri,
    ...optional('token_endpoint', metadata.tokenEndpoint),
    ...optional('backchannel_authentication_endpoint', metadata.backchannelEndpoint),
    ...optional(
      'backchannel_token_delivery_modes_supported',
      metadata.backchannelDeliveryModes?.slice(),
    ),
    ...optional('introspection_endpoint', metadata.introspectionEndpoint),
    ...optional('authorization_endpoint', metadata.authorizationEndpoint),
    ...optional('end_session_endpoint', metadata.endSessionEndpoint),
    ...optional('userinfo_endpoint', metadata.userInfoEndpoint),
    ...optional('authorization_response_iss_parameter_supported', metadata.issuerParameter),
  };
}

function optional<K extends string, V>(key: K, value: V | undefined): { [P in K]?: V } {
  return (value === undefined ? {} : { [key]: value }) as { [P in K]?: V };
}

function requireValue(value: string, name: string): void {
  if (value === '') {
    throw new IsisError(`isis: issuer metadata needs ${name}`);
  }
}

type ResolvedSettings = ReturnType<typeof resolveSettings>;

function resolveSettings(options: IssuerOptions) {
  const settings = {
    fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    leewaySeconds: options.leewaySeconds ?? DEFAULT_LEEWAY_SECONDS,
    now: options.now ?? (() => new Date()),
    keyMaxAgeMs: options.keyMaxAgeMs ?? DEFAULT_KEY_MAX_AGE_MS,
    keyExpiryMs: options.keyExpiryMs ?? DEFAULT_KEY_EXPIRY_MS,
    keyRefetchIntervalMs: options.keyRefetchIntervalMs ?? DEFAULT_KEY_REFETCH_INTERVAL_MS,
    allowInsecureRequests: options.allowInsecureRequests ?? false,
    profile: options.profile ?? PROFILE_ISIS,
    replayStore: options.replayStore,
  };
  if (
    !Number.isFinite(settings.leewaySeconds) ||
    settings.leewaySeconds < 0 ||
    settings.leewaySeconds > MAX_LEEWAY_SECONDS
  ) {
    throw new IsisError(
      `isis: the clock leeway must be between zero and 30 seconds, got ${settings.leewaySeconds}`,
    );
  }
  if (!(settings.profile instanceof Profile)) {
    throw new IsisError('isis: the profile must come from PROFILE_ISIS or standardProfile');
  }
  if (settings.keyMaxAgeMs < settings.keyRefetchIntervalMs) {
    throw new IsisError(
      `isis: the key max age ${settings.keyMaxAgeMs}ms is shorter than the key refetch interval ${settings.keyRefetchIntervalMs}ms`,
    );
  }
  if (settings.keyExpiryMs < settings.keyMaxAgeMs) {
    throw new IsisError(
      `isis: the key expiry ${settings.keyExpiryMs}ms is shorter than the key max age ${settings.keyMaxAgeMs}ms`,
    );
  }
  return settings;
}

async function discoverMetadata(url: string, transport: FetchLike, settings: ResolvedSettings) {
  const expected = new URL(url);
  const request = requestOptions({
    transport,
    allowInsecureRequests: settings.allowInsecureRequests,
  });
  try {
    let response = await oauth.discoveryRequest(expected, { algorithm: 'oidc', ...request });
    const openIdConnect = !(response.status === 404 && settings.profile.acceptsDiscoveryFallback());
    if (!openIdConnect) {
      await response.body?.cancel();
      response = await oauth.discoveryRequest(expected, { algorithm: 'oauth2', ...request });
    }
    const metadata = await oauth.processDiscoveryResponse(expected, response);
    if (metadata.issuer !== url) {
      throw issuerMismatch(url, metadata.issuer);
    }
    return { document: requireEndpoints(metadata), openIdConnect };
  } catch (failure) {
    if (failure instanceof IsisError) {
      throw failure;
    }
    if (
      failure instanceof oauth.OperationProcessingError &&
      failure.code === oauth.JSON_ATTRIBUTE_COMPARISON
    ) {
      const { body } = failure.cause as { body: { issuer: string } };
      throw issuerMismatch(url, body.issuer);
    }
    throw new IsisError(`isis: discovery of ${url} failed: ${describe(failure)}`, {
      cause: failure,
    });
  }
}

function issuerMismatch(url: string, documented: string): IssuerMismatchError {
  return new IssuerMismatchError(`the discovery document of ${url} names ${documented}`);
}

function requireEndpoints(metadata: oauth.AuthorizationServer): oauth.AuthorizationServer {
  if (!metadata.jwks_uri) {
    throw new IsisError('isis: discovery document has no jwks_uri');
  }
  return metadata;
}

function requireIssuerIdentifier(url: string, settings: ResolvedSettings): void {
  if (settings.profile.name === 'standard' && !url.includes('://')) {
    return;
  }
  requireSecure(url, settings.allowInsecureRequests, 'the issuer URL');
}

function requireSecureEndpoints(metadata: IssuerMetadata, allowInsecure: boolean): void {
  requireSecure(metadata.jwksUri, allowInsecure, 'jwksUri');
  requireSecure(metadata.tokenEndpoint, allowInsecure, 'tokenEndpoint');
  requireSecure(metadata.introspectionEndpoint, allowInsecure, 'introspectionEndpoint');
  requireSecure(metadata.authorizationEndpoint, allowInsecure, 'authorizationEndpoint');
  requireSecure(metadata.endSessionEndpoint, allowInsecure, 'endSessionEndpoint');
  requireSecure(metadata.userInfoEndpoint, allowInsecure, 'userInfoEndpoint');
}

function requireSecure(address: string | undefined, allowInsecure: boolean, what: string): void {
  if (!allowInsecure && address !== undefined && !address.toLowerCase().startsWith('https://')) {
    throw new IsisError(`isis: ${what} must use https unless allowInsecureRequests is set`);
  }
}

function describe(failure: unknown): string {
  return failure instanceof Error ? failure.message : String(failure);
}
