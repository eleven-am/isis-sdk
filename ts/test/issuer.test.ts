import { describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { clientSecret, createIssuer, discover, InvalidTokenError } from '../src/index.js';
import type { IssuerMetadata } from '../src/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

describe('issuer', () => {
  test('discover rejects an issuer that does not match its document', async () => {
    const impostor = () =>
      Promise.resolve(
        Response.json({
          issuer: 'https://someone-else.example',
          jwks_uri: 'https://someone-else.example/jwks',
          token_endpoint: 'https://someone-else.example/token',
        }),
      );
    await expect(discover('https://isis.test', { fetch: impostor })).rejects.toThrow(/discovery/);
  });

  test('discover fails when the issuer is unreachable', async () => {
    const unreachable = () => Promise.reject(new TypeError('connection refused'));
    await expect(discover('https://isis.test', { fetch: unreachable })).rejects.toThrow(
      /discovery/,
    );
  });

  test('discover refuses a plain http issuer unless insecure requests are allowed', async () => {
    const fake = await FakeIssuer.create();
    await expect(discover('http://isis.test', { fetch: fake.fetch })).rejects.toThrow(/https/);
  });

  test('discover refuses a key max age shorter than the refetch interval', async () => {
    const fake = await FakeIssuer.create();
    await expect(
      fake.connect({ keyMaxAgeMs: 10_000, keyRefetchIntervalMs: 60_000 }),
    ).rejects.toThrow(/shorter/);
  });

  test('discover refuses a discovery document without a jwks_uri', async () => {
    const withoutKeys = () =>
      Promise.resolve(
        Response.json({ issuer: 'https://isis.test', token_endpoint: 'https://isis.test/token' }),
      );
    await expect(discover('https://isis.test', { fetch: withoutKeys })).rejects.toThrow(/jwks_uri/);
  });

  test('discover refuses a response larger than the transport limit', async () => {
    const oversized = () => Promise.resolve(new Response('x'.repeat((1 << 20) + 1)));
    await expect(discover('https://isis.test', { fetch: oversized })).rejects.toThrow(/discovery/);
  });

  test('discover times out a stalled issuer', async () => {
    const stalled = (_input: string | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new Error('aborted'));
        });
      });
    await expect(discover('https://isis.test', { fetch: stalled, timeoutMs: 50 })).rejects.toThrow(
      /discovery/,
    );
  });

  test('leeway tolerates small clock skew only', async () => {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect({ leewaySeconds: 30 });
    const gate = issuer.gate(ORIGIN);
    const skewed = (ageSeconds: number): Promise<unknown> =>
      fake
        .sign('isis-assertion+jwt', {
          ...fake.standardClaims(ORIGIN, -ageSeconds),
          sub: 'user-1',
          subject_type: 'user',
          credential: 'session',
        })
        .then((assertion) => gate.verify(gateRequest(assertion)));
    await expect(skewed(10)).resolves.toBeDefined();
    await expect(skewed(120)).rejects.toMatchObject({ reason: 'expired' });
  });

  test('injected clock decides expiry', async () => {
    const fake = await FakeIssuer.create();
    const later = new Date(Date.now() + 2 * 3_600_000);
    const issuer = await fake.connect({ now: () => later });
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(issuer.gate(ORIGIN).verify(gateRequest(assertion))).rejects.toBeInstanceOf(
      InvalidTokenError,
    );
  });

  test('gate tolerates a trailing slash on the public origin', async () => {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(issuer.gate(`${ORIGIN}/`).verify(gateRequest(assertion))).resolves.toBeDefined();
  });

  test('discover refuses a key expiry shorter than the key max age', async () => {
    const fake = await FakeIssuer.create();
    await expect(fake.connect({ keyMaxAgeMs: 60_000, keyExpiryMs: 30_000 })).rejects.toThrow(
      /expiry/,
    );
  });

  describe('created from metadata', () => {
    const metadata: IssuerMetadata = {
      issuer: 'https://isis.test',
      jwksUri: 'https://isis.test/jwks.json',
      tokenEndpoint: 'https://isis.test/token',
    };

    test('makes no network request at construction', () => {
      const unreachable = () => Promise.reject(new TypeError('no network'));
      const issuer = createIssuer(metadata, { fetch: unreachable });
      expect(issuer.url).toBe('https://isis.test');
    });

    test('requires the issuer, key set and token endpoint', () => {
      for (const missing of ['issuer', 'jwksUri', 'tokenEndpoint'] as const) {
        expect(() => createIssuer({ ...metadata, [missing]: '' }), missing).toThrow(missing);
      }
    });

    test('refuses plain http unless insecure requests are allowed', () => {
      const plain = { ...metadata, jwksUri: 'http://isis.test/jwks.json' };
      expect(() => createIssuer(plain)).toThrow(/https/);
      expect(() => createIssuer(plain, { allowInsecureRequests: true })).not.toThrow();
    });

    test('introspection and sign-out need their endpoints', () => {
      const issuer = createIssuer(metadata);
      expect(() =>
        issuer.resource({
          uri: 'https://api.example.com',
          introspection: { clientId: 'api', auth: clientSecret('s') },
        }),
      ).toThrow(/introspection_endpoint/);
      const complete = createIssuer({
        ...metadata,
        introspectionEndpoint: 'https://isis.test/introspect',
      });
      expect(() =>
        complete.resource({
          uri: 'https://api.example.com',
          introspection: { clientId: 'api', auth: clientSecret('s') },
        }),
      ).not.toThrow();
    });
  });
});
