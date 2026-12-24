import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  InvalidAcrValuesError,
  InvalidReturnToError,
  IsisError,
  publicClient,
  standardProfile,
} from '../src/index.js';
import type { FetchLike } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import {
  ada,
  callbackFor,
  completeSignIn,
  FLOW_COOKIE,
  newAppWorld,
  REDIRECT_URL,
  startSignIn,
  webConfig,
} from './appworld.js';

describe('app', () => {
  test('sign-in sends authorization request and sealed cookie', async () => {
    const { app } = await newAppWorld();
    const { location, setCookie } = await startSignIn(app, {
      returnTo: '/dashboard',
      prompt: 'login',
      maxAgeSeconds: 300,
      acrValues: ['phr'],
    });
    const query = new URL(location).searchParams;
    expect(Object.fromEntries(query)).toMatchObject({
      response_type: 'code',
      client_id: 'web',
      redirect_uri: REDIRECT_URL,
      code_challenge_method: 'S256',
      prompt: 'login',
      max_age: '300',
      acr_values: 'phr',
    });
    expect(query.get('scope')?.split(' ')).toContain('openid');
    expect(query.get('state')).toBeTruthy();
    expect(query.get('nonce')).toBeTruthy();
    expect(query.get('code_challenge')).toBeTruthy();
    expect(setCookie.startsWith(`${FLOW_COOKIE}=`)).toBe(true);
    for (const attribute of ['Secure', 'HttpOnly', 'Path=/', 'SameSite=Lax']) {
      expect(setCookie).toContain(attribute);
    }
    expect(setCookie).not.toContain('Domain');
    for (const secret of [query.get('state'), query.get('nonce'), '/dashboard']) {
      expect(setCookie).not.toContain(secret);
    }
  });

  test('sign-in rejects non-local return path', async () => {
    const { app } = await newAppWorld();
    for (const returnTo of [
      'https://evil.example',
      'https://x',
      '//evil.example',
      '//x',
      '/\\evil.example',
      '/\\x',
      '/\t/evil.example',
      '/\n/evil.example',
      '/ok\\path',
      '/ok\u0000',
      '/%2F/evil.example',
      '/%zz',
      'dashboard',
    ]) {
      await expect(app.signIn(new Headers(), { returnTo }), returnTo).rejects.toBeInstanceOf(
        InvalidReturnToError,
      );
    }
  });

  test('sign-in leaves resource scopes empty on the caller', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    expect(signedIn.caller.scopes).toEqual([]);
    expect(signedIn.scopes.join(' ')).toBe('openid profile email groups offline_access');
  });

  test('sign-in challenge is the S256 of the verifier sent to the token endpoint', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    const verifier = world.fake.requests
      .map((request) => request.form)
      .find((form) => form.get('grant_type') === 'authorization_code')
      ?.get('code_verifier');
    expect(verifier).toBeTruthy();
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier ?? ''));
    expect(new URL(location).searchParams.get('code_challenge')).toBe(
      Buffer.from(digest).toString('base64url'),
    );
  });

  test('app requires complete configuration', async () => {
    const { issuer } = await newAppWorld();
    const base = webConfig();
    const without = (name: string) =>
      Object.fromEntries(Object.entries(base).filter(([key]) => key !== name));
    const rejected: unknown[] = [
      { ...base, clientId: '' },
      without('auth'),
      { ...base, redirectUrl: '' },
      without('stateKey'),
      { ...base, stateKey: new Uint8Array(32) },
      { ...base, stateKey: new Uint8Array(16).fill(1) },
    ];
    for (const config of rejected) {
      expect(() => issuer.app(config as Parameters<typeof issuer.app>[0])).toThrow(IsisError);
    }
    expect(() => clientSecret('')).toThrow(IsisError);
  });
});

describe('sign-in limits', () => {
  test('bounds the return path and keeps the flow cookie within 4096 bytes', async () => {
    const { app } = await newAppWorld();
    const longest = `/${'&'.repeat(2047)}`;
    const options = {
      returnTo: longest,
      maxAgeSeconds: 3600,
      acrValues: [
        'urn:mace:incommon:iap:silver',
        'urn:mace:incommon:iap:bronze',
        'phishing-resistant',
      ],
    };
    const { setCookie } = await startSignIn(app, options);
    expect(setCookie.length).toBeLessThanOrEqual(4096);
    await expect(
      app.signIn(new Headers(), { ...options, returnTo: `${longest}a` }),
    ).rejects.toBeInstanceOf(InvalidReturnToError);
    await expect(
      app.signIn(new Headers(), { returnTo: `/${'é'.repeat(1024)}` }),
    ).rejects.toBeInstanceOf(InvalidReturnToError);
  });

  test('a public client signs in with PKCE only and refreshes', async () => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'spa', public: true, redirectUri: REDIRECT_URL });
    const issuer = await fake.connect();
    const app = issuer.app({
      ...webConfig(),
      clientId: 'spa',
      auth: publicClient(),
    });
    const { location, cookie } = await startSignIn(app);
    const signedIn = await app.complete(
      callbackFor(fake.authorize(location, ada), cookie),
      new Headers(),
    );
    await app.refresh(signedIn.tokens.refreshToken ?? '', signedIn.caller.subject);
    expect(fake.requests).toHaveLength(2);
    expect(fake.requests[0]?.form.get('code_verifier')).toBeTruthy();
    for (const request of fake.requests) {
      expect(request.headers.get('authorization')).toBeNull();
      expect(request.form.get('client_assertion')).toBeNull();
      expect(request.form.get('client_id')).toBe('spa');
    }
  });
});

describe('sign-in scopes', () => {
  test('a standard profile does not take scp from the id token', async () => {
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
    const profile = standardProfile({ accessTokenTypes: ['at+jwt'] });
    const issuer = await fake.connect({ fetch, profile });
    const app = issuer.app(webConfig());
    const { location, cookie } = await startSignIn(app);
    const target = fake.authorize(location, ada);
    idToken = await fake.standardIDToken({
      audience: 'web',
      claims: {
        sub: 'user-1',
        nonce: new URL(location).searchParams.get('nonce'),
        scp: ['admin'],
      },
    });
    const signedIn = await app.complete(callbackFor(target, cookie), new Headers());
    expect(signedIn.caller.scopes).toEqual([]);
  });
});

describe('sign-in request bounds', () => {
  test.each([
    [0.5, '1'],
    [0.000001, '1'],
    [1, '1'],
    [1.5, '1'],
  ])('maxAgeSeconds %s is sent as max_age=%s', async (maxAgeSeconds, expected) => {
    const { app } = await newAppWorld();
    const { location } = await startSignIn(app, { maxAgeSeconds });
    expect(new URL(location).searchParams.get('max_age')).toBe(expected);
  });

  test('ACR values are bounded so the flow cookie stays deliverable', async () => {
    const { app } = await newAppWorld();
    const { setCookie } = await startSignIn(app, {
      returnTo: `/${'r'.repeat(2047)}`,
      maxAgeSeconds: 3600,
      acrValues: ['a'.repeat(127), 'b'.repeat(128)],
    });
    expect(setCookie.length).toBeLessThanOrEqual(4096);
    const headers = new Headers();
    await expect(
      app.signIn(headers, { acrValues: ['a'.repeat(128), 'b'.repeat(128)] }),
    ).rejects.toBeInstanceOf(InvalidAcrValuesError);
    expect(headers.has('set-cookie')).toBe(false);
  });
});
