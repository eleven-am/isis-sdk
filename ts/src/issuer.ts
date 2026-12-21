import * as oauth from 'oauth4webapi';
import { canonicalOrigin } from './address.js';
import { App } from './app.js';
import type { AppConfig } from './app.js';
import { Gate } from './gate.js';
import { IsisError } from './errors.js';
import { KeySet, DEFAULT_KEY_MAX_AGE_MS, DEFAULT_KEY_REFETCH_INTERVAL_MS } from './keyset.js';
import { requestOptions } from './oauth.js';
import { Resource } from './resource.js';
import { ServiceClient } from './service.js';
import type { ServiceConfig } from './service.js';
import type { ResourceConfig } from './resource.js';
import { createTransport, DEFAULT_TIMEOUT_MS } from './transport.js';
import type { FetchLike } from './transport.js';
import { TYPE_ASSERTION } from './jwt.js';
import { TypedVerifier } from './jwt.js';
import type { VerifierContext } from './jwt.js';

export interface DiscoverOptions {
  readonly fetch?: FetchLike;
  readonly timeoutMs?: number;
  readonly leewaySeconds?: number;
  readonly now?: () => Date;
  readonly keyMaxAgeMs?: number;
  readonly keyRefetchIntervalMs?: number;
  readonly allowInsecureRequests?: boolean;
}

const DEFAULT_LEEWAY_SECONDS = 30;

export class Issuer implements VerifierContext {
  readonly url: string;
  readonly metadata: oauth.AuthorizationServer;
  readonly transport: FetchLike;
  readonly fetch: FetchLike;
  readonly keys: KeySet;
  readonly leewaySeconds: number;
  readonly allowInsecureRequests: boolean;
  readonly #clock: () => Date;

  constructor(parts: {
    url: string;
    metadata: oauth.AuthorizationServer;
    transport: FetchLike;
    fetch: FetchLike;
    keys: KeySet;
    leewaySeconds: number;
    clock: () => Date;
    allowInsecureRequests: boolean;
  }) {
    this.url = parts.url;
    this.metadata = parts.metadata;
    this.transport = parts.transport;
    this.fetch = parts.fetch;
    this.keys = parts.keys;
    this.leewaySeconds = parts.leewaySeconds;
    this.allowInsecureRequests = parts.allowInsecureRequests;
    this.#clock = parts.clock;
  }

  now(): Date {
    return this.#clock();
  }

  gate(publicOrigin: string): Gate {
    return new Gate(new TypedVerifier(this, TYPE_ASSERTION, canonicalOrigin(publicOrigin)));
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

export async function discover(issuerUrl: string, options: DiscoverOptions = {}): Promise<Issuer> {
  const settings = resolveSettings(options);
  const url = issuerUrl.replace(/\/+$/, '');
  requireSecure(url, settings.allowInsecureRequests, 'the issuer URL');
  const transport = createTransport({ fetch: settings.fetch, timeoutMs: settings.timeoutMs });
  const metadata = await readMetadata(url, transport, settings.allowInsecureRequests);
  requireSecure(metadata.jwks_uri, settings.allowInsecureRequests, 'jwks_uri');
  requireSecure(metadata.token_endpoint, settings.allowInsecureRequests, 'token_endpoint');
  return new Issuer({
    url,
    metadata,
    transport,
    fetch: settings.fetch,
    keys: new KeySet({
      uri: metadata.jwks_uri ?? '',
      transport,
      maxAgeMs: settings.keyMaxAgeMs,
      refetchIntervalMs: settings.keyRefetchIntervalMs,
    }),
    leewaySeconds: settings.leewaySeconds,
    clock: settings.now,
    allowInsecureRequests: settings.allowInsecureRequests,
  });
}

function resolveSettings(options: DiscoverOptions) {
  const settings = {
    fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    leewaySeconds: options.leewaySeconds ?? DEFAULT_LEEWAY_SECONDS,
    now: options.now ?? (() => new Date()),
    keyMaxAgeMs: options.keyMaxAgeMs ?? DEFAULT_KEY_MAX_AGE_MS,
    keyRefetchIntervalMs: options.keyRefetchIntervalMs ?? DEFAULT_KEY_REFETCH_INTERVAL_MS,
    allowInsecureRequests: options.allowInsecureRequests ?? false,
  };
  if (settings.keyMaxAgeMs < settings.keyRefetchIntervalMs) {
    throw new IsisError(
      `isis: the key max age ${settings.keyMaxAgeMs}ms is shorter than the key refetch interval ${settings.keyRefetchIntervalMs}ms`,
    );
  }
  return settings;
}

async function readMetadata(
  url: string,
  transport: FetchLike,
  allowInsecure: boolean,
): Promise<oauth.AuthorizationServer> {
  const expected = new URL(url);
  try {
    const response = await oauth.discoveryRequest(expected, {
      algorithm: 'oidc',
      ...requestOptions({ transport, allowInsecureRequests: allowInsecure }),
    });
    const metadata = await oauth.processDiscoveryResponse(expected, response);
    return requireEndpoints(metadata);
  } catch (failure) {
    if (failure instanceof IsisError) {
      throw failure;
    }
    throw new IsisError(`isis: discovery of ${url} failed: ${describe(failure)}`, {
      cause: failure,
    });
  }
}

function requireEndpoints(metadata: oauth.AuthorizationServer): oauth.AuthorizationServer {
  if (!metadata.jwks_uri) {
    throw new IsisError('isis: discovery document has no jwks_uri');
  }
  if (!metadata.token_endpoint) {
    throw new IsisError('isis: discovery document has no token_endpoint');
  }
  return metadata;
}

function requireSecure(address: string | undefined, allowInsecure: boolean, what: string): void {
  if (!allowInsecure && address !== undefined && !address.toLowerCase().startsWith('https://')) {
    throw new IsisError(`isis: ${what} must use https unless allowInsecureRequests is set`);
  }
}

function describe(failure: unknown): string {
  return failure instanceof Error ? failure.message : String(failure);
}
