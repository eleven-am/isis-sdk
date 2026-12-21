import { webcrypto } from 'node:crypto';
import { afterEach, describe, expect, test } from 'vitest';
import { clientSecret, OAuthError, privateKey } from '@eleven-am/isis-sdk';
import type { Issuer, ServiceConfig } from '@eleven-am/isis-sdk';
import {
  expectStatus,
  issuerFor,
  scope,
  sendThroughEnvoy,
  stackAvailable,
  stackOf,
  Upstream,
} from './harness.js';
import type { World } from './world.js';

const SIGNING = { name: 'ECDSA', namedCurve: 'P-256' } as const;

function bearer(token: string) {
  return {
    headers: new Headers({ authorization: `Bearer ${token}` }),
    method: 'GET',
    url: '/things',
  };
}

function resourceFor(world: World, issuer: Issuer, introspect: boolean) {
  const { vault } = world.resources;
  return issuer.resource({
    uri: vault.uri,
    ...(introspect
      ? { introspection: { clientId: vault.client_id, auth: clientSecret(vault.client_secret) } }
      : {}),
  });
}

function secretService(world: World, issuer: Issuer, dpop?: NonNullable<ServiceConfig['dpopKey']>) {
  return issuer.service({
    clientId: world.services.secret.client_id,
    auth: clientSecret(world.services.secret.client_secret),
    ...(dpop === undefined ? {} : { dpopKey: dpop }),
  });
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
  return new Uint8Array(Buffer.from(body, 'base64'));
}

function keyService(world: World, issuer: Issuer, key: CryptoKey) {
  return issuer.service({
    clientId: world.services.key.client_id,
    auth: privateKey(key, world.services.key.key_id),
  });
}

describe.skipIf(!stackAvailable)('service and resource', () => {
  let upstream: Upstream | undefined;

  afterEach(async () => {
    await upstream?.close();
    upstream = undefined;
  });

  test('client credentials with a secret verify locally and by introspection', async () => {
    const { world } = stackOf();
    const issuer = await issuerFor(world);
    const read = scope(world, 'things.read');
    const token = await secretService(world, issuer)
      .tokenSource(world.resources.vault.uri, read)
      .token();
    expect(token.tokenType).toBe('bearer');
    for (const introspect of [false, true]) {
      const caller = await resourceFor(world, issuer, introspect).verify(bearer(token.accessToken));
      expect(caller).toMatchObject({
        kind: 'service',
        clientId: world.services.secret.client_id,
        credential: 'oauth',
      });
      expect(caller.scopes).toContain(read);
      expect(caller.service?.ownerId).toBeTruthy();
    }
  });

  test('introspection refuses a token issued for another resource', async () => {
    const { world } = stackOf();
    const issuer = await issuerFor(world);
    const token = await secretService(world, issuer).tokenSource(world.resources.vault.uri).token();
    const other = issuer.resource({
      uri: world.resources.other.uri,
      introspection: {
        clientId: world.resources.other.client_id,
        auth: clientSecret(world.resources.other.client_secret),
      },
    });
    await expect(other.verify(bearer(token.accessToken))).rejects.toThrow();
  });

  test('client credentials with a private key JWT', async () => {
    const { world } = stackOf();
    const issuer = await issuerFor(world);
    const key = await webcrypto.subtle.importKey(
      'pkcs8',
      pemToDer(world.services.key.private_key_pkcs8_pem),
      SIGNING,
      false,
      ['sign'],
    );
    const service = keyService(world, issuer, key);
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = await service
        .tokenSource(world.resources.vault.uri, scope(world, 'things.read'))
        .token();
      const caller = await resourceFor(world, issuer, true).verify(bearer(token.accessToken));
      expect(caller.clientId).toBe(world.services.key.client_id);
    }
  });

  test('a private key JWT signed with the wrong key is refused', async () => {
    const { world } = stackOf();
    const stranger = await webcrypto.subtle.generateKey(SIGNING, false, ['sign', 'verify']);
    const service = keyService(world, await issuerFor(world), stranger.privateKey);
    const failure: unknown = await service
      .tokenSource(world.resources.vault.uri)
      .token()
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(OAuthError);
    expect((failure as OAuthError).code).toBe('invalid_client');
  });

  test('a DPoP-bound token reaches the gate through Envoy', async () => {
    const { world } = stackOf();
    const issuer = await issuerFor(world);
    upstream = await Upstream.start(world, issuer);
    const dpop = await webcrypto.subtle.generateKey(SIGNING, false, ['sign', 'verify']);
    const service = secretService(world, issuer, dpop);
    const { vault } = world.resources;
    const read = scope(world, 'things.read');
    const token = await service.tokenSource(vault.uri, read).token();
    expect(token.tokenType).toBe('dpop');
    const reply = await service.fetch(vault.uri, read)(`${vault.uri}/things`);
    await expectStatus(reply, 200);
    const { caller } = await upstream.next();
    expect(caller).toMatchObject({ kind: 'service', clientId: world.services.secret.client_id });
    await expect(
      resourceFor(world, issuer, false).verify(bearer(token.accessToken)),
    ).rejects.toThrow();
  });

  test('a service calls a passkey-protected hosted API through Envoy', async () => {
    const { world } = stackOf();
    const issuer = await issuerFor(world);
    upstream = await Upstream.start(world, issuer);
    const { vault } = world.resources;
    const read = scope(world, 'things.read');
    const reply = await secretService(world, issuer).fetch(vault.uri, read)(`${vault.uri}/things`);
    await expectStatus(reply, 200);
    const { caller } = await upstream.next();
    expect(caller).toMatchObject({ kind: 'service', credential: 'oauth' });
    expect(caller.service?.slug).toMatch(/^secret-service/);
  });

  test('Envoy challenges an anonymous caller of a hosted API', async () => {
    const { world } = stackOf();
    const reply = await sendThroughEnvoy(world, world.applications.vault.host, '/api/things');
    expect(String(reply.headers['www-authenticate'])).toContain('resource_metadata=');
    await expectStatus(reply, 401);
  });
});
