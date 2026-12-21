import { webcrypto } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, describe, expect, test } from 'vitest';
import { clientSecret, discover, requireScope } from '@eleven-am/isis-sdk';
import type { Caller, FetchLike } from '@eleven-am/isis-sdk';
import { toNodeHandler } from '@eleven-am/isis-sdk/node';
import {
  closeServer,
  envoyFetch,
  expectStatus,
  listen,
  scope,
  stackAvailable,
  stackOf,
} from './harness.js';
import type { World } from './world.js';

const SIGNING = { name: 'ECDSA', namedCurve: 'P-256' } as const;

interface TlsTerminatingProxy {
  readonly fetch: FetchLike;
  readonly forwarded: () => Headers;
}

function tlsTerminatingProxy(world: World, backendOrigin: string): TlsTerminatingProxy {
  const publicHost = new URL(world.resources.vault.uri).host;
  const throughEnvoy = envoyFetch(world);
  let forwarded = new Headers();
  return {
    forwarded: () => forwarded,
    fetch: (input, init) => {
      const target = new URL(input);
      if (target.host !== publicHost) {
        return throughEnvoy(input, init);
      }
      forwarded = new Headers(init?.headers);
      return fetch(`${backendOrigin}${target.pathname}${target.search}`, init);
    },
  };
}

function backendOriginOf(server: Server): string {
  return `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
}

describe.skipIf(!stackAvailable)('a DPoP-bound token behind a TLS-terminating proxy', () => {
  let backend: Server | undefined;

  afterEach(async () => {
    if (backend !== undefined) {
      await closeServer(backend);
      backend = undefined;
    }
  });

  test.each([
    { mode: 'local', introspect: false },
    { mode: 'introspection', introspect: true },
  ])('is verified by a resource in $mode mode', async ({ introspect }) => {
    const { world } = stackOf();
    const { vault } = world.resources;
    const read = scope(world, 'things.read');
    const callers: Caller[] = [];
    let relay: (request: Request) => Promise<Response> = () =>
      Promise.resolve(new Response(null, { status: 503 }));
    backend = createServer(toNodeHandler((request) => relay(request)));
    await listen(backend, 0, '127.0.0.1');
    const backendOrigin = backendOriginOf(backend);
    const proxy = tlsTerminatingProxy(world, backendOrigin);
    const issuer = await discover(world.origins.issuer, {
      fetch: proxy.fetch,
      allowInsecureRequests: true,
      timeoutMs: 20_000,
    });
    const resource = issuer.resource({
      uri: vault.uri,
      ...(introspect
        ? { introspection: { clientId: vault.client_id, auth: clientSecret(vault.client_secret) } }
        : {}),
    });
    relay = resource.protect((_request, caller) => {
      callers.push(caller);
      return new Response(null, { status: 200 });
    }, requireScope(read));

    const dpop = await webcrypto.subtle.generateKey(SIGNING, false, ['sign', 'verify']);
    const service = issuer.service({
      clientId: world.services.secret.client_id,
      auth: clientSecret(world.services.secret.client_secret),
      dpopKey: dpop,
    });
    const reply = await service.fetch(vault.uri, read)(`${vault.uri}/things`);
    await expectStatus(reply, 200);
    expect(callers[0]).toMatchObject({
      kind: 'service',
      clientId: world.services.secret.client_id,
    });

    const replayed = await fetch(`${backendOrigin}/api/things`, { headers: proxy.forwarded() });
    expect(replayed.headers.get('www-authenticate')).toContain('invalid_dpop_proof');
    await expectStatus(replayed, 401);

    const bearerHeaders = new Headers(proxy.forwarded());
    bearerHeaders.set(
      'authorization',
      (bearerHeaders.get('authorization') ?? '').replace(/^DPoP/i, 'Bearer'),
    );
    const bearer = await fetch(`${backendOrigin}/api/things`, { headers: bearerHeaders });
    expect(bearer.headers.get('www-authenticate')).toContain('invalid_token');
    await expectStatus(bearer, 401);
  });
});
