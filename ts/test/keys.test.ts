import { describe, expect, test, vi } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { InvalidTokenError, KeysUnavailableError } from '../src/index.js';
import type { Resource } from '../src/index.js';
import { bearerRequest, forgedToken, RESOURCE_URI, sleep, userCaller } from './helpers.js';
import type { DiscoverOptions } from '../src/index.js';

const SHORT_MAX_AGE = 300;
const SHORT_INTERVAL = 100;
const SHORT_WINDOWS = { keyMaxAgeMs: SHORT_MAX_AGE, keyRefetchIntervalMs: SHORT_INTERVAL };

async function verifyingResource(options: DiscoverOptions = {}) {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect(options);
  return { fake, resource: issuer.resource({ uri: RESOURCE_URI }) };
}

function freshToken(fake: FakeIssuer): Promise<string> {
  return fake.accessToken({
    resource: RESOURCE_URI,
    caller: userCaller(),
    lifetimeSeconds: 3 * 3600,
  });
}

function verify(resource: Resource, token: string): Promise<unknown> {
  return resource.verify(bearerRequest(token));
}

describe('key set', () => {
  test('rotated out key stops verifying once the cache expires', async () => {
    const { fake, resource } = await verifyingResource(SHORT_WINDOWS);
    const token = await freshToken(fake);
    await verify(resource, token);
    await fake.rotateKey();
    await sleep(SHORT_MAX_AGE + SHORT_INTERVAL);
    await expect(verify(resource, token)).rejects.toMatchObject({ reason: 'unknown_kid' });
  });

  test('forged tokens cause one key set fetch per interval', async () => {
    vi.useFakeTimers({ toFake: ['performance'] });
    try {
      const { fake, resource } = await verifyingResource({
        keyRefetchIntervalMs: 300,
        keyMaxAgeMs: 3_600_000,
        keyExpiryMs: 3_600_000,
      });
      await verify(resource, await freshToken(fake));
      const forged = await Promise.all(
        Array.from({ length: 20 }, () => forgedToken(fake, RESOURCE_URI, 'at+jwt', 'forged')),
      );
      vi.advanceTimersByTime(350);
      const before = fake.jwksFetches;
      for (const token of forged) {
        await expect(verify(resource, token)).rejects.toMatchObject({ reason: 'unknown_kid' });
      }
      expect(fake.jwksFetches - before).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  test('frozen claim clock does not freeze the key cache', async () => {
    const frozen = new Date();
    const { fake, resource } = await verifyingResource({
      now: () => frozen,
      keyRefetchIntervalMs: SHORT_INTERVAL,
    });
    await verify(resource, await freshToken(fake));
    await fake.rotateKey();
    const rotated = await freshToken(fake);
    await sleep(2 * SHORT_INTERVAL);
    await expect(verify(resource, rotated)).resolves.toBeDefined();
  });

  test('key set is not refetched inside its max age', async () => {
    const { fake, resource } = await verifyingResource({
      keyMaxAgeMs: 3_600_000,
      keyExpiryMs: 3_600_000,
    });
    const token = await freshToken(fake);
    for (let attempt = 0; attempt < 3; attempt++) {
      await verify(resource, token);
    }
    expect(fake.jwksFetches).toBe(1);
  });

  test('key set is refetched once its max age has passed', async () => {
    const { fake, resource } = await verifyingResource(SHORT_WINDOWS);
    const token = await freshToken(fake);
    await verify(resource, token);
    await sleep(SHORT_MAX_AGE + SHORT_INTERVAL);
    await verify(resource, token);
    expect(fake.jwksFetches).toBe(2);
  });

  test('outage keeps verifying with the last fetched keys', async () => {
    const { fake, resource } = await verifyingResource(SHORT_WINDOWS);
    const token = await freshToken(fake);
    await verify(resource, token);
    fake.close();
    await sleep(SHORT_MAX_AGE + SHORT_INTERVAL);
    await expect(verify(resource, token)).resolves.toBeDefined();
  });

  test('outage refuses once the key set passes its expiry', async () => {
    const { fake, resource } = await verifyingResource({ ...SHORT_WINDOWS, keyExpiryMs: 600 });
    const token = await freshToken(fake);
    await verify(resource, token);
    fake.close();
    await sleep(SHORT_MAX_AGE + SHORT_INTERVAL);
    await expect(verify(resource, token)).resolves.toBeDefined();
    await sleep(300);
    await expect(verify(resource, token)).rejects.toBeInstanceOf(KeysUnavailableError);
  });

  test('outage still refuses a token the held keys do not cover', async () => {
    const { fake, resource } = await verifyingResource(SHORT_WINDOWS);
    await verify(resource, await freshToken(fake));
    fake.close();
    await sleep(SHORT_INTERVAL + 50);
    const forged = await forgedToken(fake, RESOURCE_URI, 'at+jwt', 'forged');
    await expect(verify(resource, forged)).rejects.toBeInstanceOf(KeysUnavailableError);
  });

  test('key never fetched is unavailable', async () => {
    const { fake, resource } = await verifyingResource();
    const token = await freshToken(fake);
    fake.close();
    await expect(verify(resource, token)).rejects.toBeInstanceOf(KeysUnavailableError);
  });

  test('successful fetch without a key refuses it', async () => {
    const { fake, resource } = await verifyingResource(SHORT_WINDOWS);
    const token = await freshToken(fake);
    await verify(resource, token);
    await fake.rotateKey();
    await sleep(SHORT_MAX_AGE + SHORT_INTERVAL);
    await expect(verify(resource, token)).rejects.toBeInstanceOf(InvalidTokenError);
  });

  test('concurrent verifications share one key set fetch', async () => {
    const { fake, resource } = await verifyingResource();
    const token = await freshToken(fake);
    await Promise.all(Array.from({ length: 16 }, () => verify(resource, token)));
    expect(fake.jwksFetches).toBe(1);
  });

  test('a key set without keys is unavailable', async () => {
    const fake = await FakeIssuer.create();
    const empty = (input: string | URL, init?: RequestInit) =>
      new URL(input).pathname === '/.well-known/jwks.json'
        ? Promise.resolve(Response.json({ keys: [] }))
        : fake.fetch(input, init);
    const issuer = await fake.connect({ fetch: empty });
    const resource = issuer.resource({ uri: RESOURCE_URI });
    await expect(verify(resource, await freshToken(fake))).rejects.toBeInstanceOf(
      KeysUnavailableError,
    );
  });
});
