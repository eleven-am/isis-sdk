import { afterEach, describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import {
  clientSecret,
  createIssuer,
  discover,
  InvalidTokenError,
  IssuerMismatchError,
  KeysUnavailableError,
} from '../src/index.js';
import type { IssuerMetadata } from '../src/index.js';
import {
  bearerRequest,
  gateRequest,
  oauthCaller,
  ORIGIN,
  RESOURCE_URI,
  userCaller,
} from './helpers.js';
import { ada, completeSignIn, REDIRECT_URL, startSignIn, webConfig } from './appworld.js';
import { closeServers, countingSink, listen, redirectingTo } from './servers.js';

afterEach(closeServers);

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
          htm: 'GET',
          htu: ORIGIN + '/',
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

  test.each([Number.POSITIVE_INFINITY, Number.NaN, -1])(
    'discover refuses a clock leeway of %s seconds',
    async (leewaySeconds) => {
      const fake = await FakeIssuer.create();
      await expect(fake.connect({ leewaySeconds })).rejects.toThrow(/clock leeway/);
    },
  );

  test('discover accepts a clock leeway of zero', async () => {
    const fake = await FakeIssuer.create();
    await expect(fake.connect({ leewaySeconds: 0 })).resolves.toBeDefined();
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

describe('exact issuer identifiers', () => {
  test('a path issuer with a trailing slash is kept and signs in', async () => {
    const fake = await FakeIssuer.create({ issuerPath: '/application/o/app/' });
    const issuer = await fake.connect();
    expect(issuer.url).toBe(fake.url);
    expect(issuer.url.endsWith('/')).toBe(true);
    fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
    const app = issuer.app(webConfig());
    const started = await startSignIn(app, {});
    const callback = fake.authorize(started.location, ada);
    await expect(
      completeSignIn({ fake, issuer, app }, callback, started.cookie),
    ).resolves.toMatchObject({
      caller: { subject: ada.subject },
    });
  });

  const origin = 'https://isis.test';
  const mismatches: readonly [string, string, string][] = [
    ['document adds a slash', origin, `${origin}/`],
    ['configured adds a slash', `${origin}/`, origin],
    ['one character differs', `${origin}/app/`, `${origin}/apq/`],
    ['path slash missing in the document', `${origin}/app/`, `${origin}/app`],
  ];

  test.each(mismatches)('refuses when the %s', async (_name, configured, documented) => {
    const stub = () =>
      Promise.resolve(Response.json({ issuer: documented, jwks_uri: `${origin}/jwks` }));
    await expect(discover(configured, { fetch: stub })).rejects.toBeInstanceOf(IssuerMismatchError);
  });
});

describe('redirects on issuer calls', () => {
  test('discovery does not follow them', async () => {
    const sink = await countingSink();
    const redirector = await redirectingTo(sink.url);
    await expect(discover(redirector, { allowInsecureRequests: true })).rejects.toThrow(
      /discovery/,
    );
    expect(sink.requests()).toBe(0);
  });

  test('the key set fetch does not follow them', async () => {
    const fake = await FakeIssuer.create();
    let fetched = 0;
    const keys = await (await fake.fetch(`${fake.url}/.well-known/jwks.json`)).text();
    const published = await listen((_request, response) => {
      fetched++;
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(keys);
    });
    const redirector = await redirectingTo(published);
    const issuer = createIssuer(
      { issuer: fake.url, jwksUri: `${redirector}/.well-known/jwks.json` },
      { allowInsecureRequests: true },
    );
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    await expect(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
    ).rejects.toBeInstanceOf(KeysUnavailableError);
    expect(fetched).toBe(0);
  });
});

describe('ready', () => {
  test('fetches the keys once and reports failures', async () => {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect();
    expect(fake.jwksFetches).toBe(0);
    await issuer.ready();
    await issuer.ready();
    expect(fake.jwksFetches).toBe(1);
    const broken = await FakeIssuer.create();
    const unreachable = await broken.connect();
    broken.close();
    await expect(unreachable.ready()).rejects.toBeInstanceOf(KeysUnavailableError);
  });
});
