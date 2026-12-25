import { describe, expect, test } from 'vitest';
import { AMR_MULTI_FACTOR, AMR_PASSWORD } from '../src/index.js';
import type { FetchLike, SignInOptions } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { ada, callbackFor, newAppWorld, REDIRECT_URL, startSignIn, webConfig } from './appworld.js';

describe('app', () => {
  test('complete exposes the authentication method references of the id token', async () => {
    const { app, fake } = await newAppWorld();
    const { location, cookie } = await startSignIn(app);
    const signedIn = await app.complete(
      callbackFor(
        fake.authorize(location, { ...ada, amr: [AMR_PASSWORD, AMR_MULTI_FACTOR] }),
        cookie,
      ),
      new Headers(),
    );
    expect(signedIn.caller.amr).toEqual(['pwd', 'mfa']);
  });

  test('complete leaves amr undefined when the id token carries none', async () => {
    const { app, fake } = await newAppWorld();
    const { location, cookie } = await startSignIn(app);
    const signedIn = await app.complete(
      callbackFor(fake.authorize(location, ada), cookie),
      new Headers(),
    );
    expect(signedIn.caller.amr).toBeUndefined();
  });
});

describe('requested authentication strength', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const cases: Record<
    string,
    { options: SignInOptions; claims: () => Record<string, unknown>; reason?: string }
  > = {
    'recent authentication': {
      options: { maxAgeSeconds: 300 },
      claims: () => ({ auth_time: now() - 100 }),
    },
    'stale authentication': {
      options: { maxAgeSeconds: 300 },
      claims: () => ({ auth_time: now() - 400 }),
      reason: 'stale_authentication',
    },
    'auth_time missing': {
      options: { maxAgeSeconds: 300 },
      claims: () => ({}),
      reason: 'malformed',
    },
    'acr in the list': { options: { acrValues: ['phr', 'mfa'] }, claims: () => ({ acr: 'mfa' }) },
    'acr outside the list': {
      options: { acrValues: ['phr', 'mfa'] },
      claims: () => ({ acr: 'pwd' }),
      reason: 'unmet_acr',
    },
    'acr missing': { options: { acrValues: ['phr'] }, claims: () => ({}), reason: 'unmet_acr' },
    'neither max_age nor acr': { options: {}, claims: () => ({}) },
    'unrequested old auth_time': { options: {}, claims: () => ({ auth_time: now() - 3600 }) },
  };

  test.each(Object.entries(cases))('%s', async (_name, scenario) => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
    let idToken = '';
    const fetch: FetchLike = async (input, init) => {
      const response = await fake.fetch(input, init);
      if (!new URL(new Request(input, init).url).pathname.endsWith('/oauth2/token')) {
        return response;
      }
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({ ...body, id_token: idToken });
    };
    const issuer = await fake.connect({ fetch });
    const app = issuer.app(webConfig());
    const { location, cookie } = await startSignIn(app, scenario.options);
    const target = fake.authorize(location, ada);
    idToken = await fake.standardIDToken({
      audience: 'web',
      claims: {
        sub: 'user-1',
        sid: 'sid-1',
        nonce: new URL(location).searchParams.get('nonce'),
        ...scenario.claims(),
      },
    });
    const completed = app.complete(callbackFor(target, cookie), new Headers());
    if (scenario.reason === undefined) {
      await expect(completed).resolves.toBeDefined();
      return;
    }
    await expect(completed).rejects.toMatchObject({ reason: scenario.reason });
  });
});
