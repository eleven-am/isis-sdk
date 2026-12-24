import { describe, expect, test } from 'vitest';
import { clientSecret, IsisError, UserInfoUnavailableError } from '../src/index.js';
import type { Claims } from '../src/index.js';
import type { FetchLike } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import {
  ada,
  callbackFor,
  completeSignIn,
  newAppWorld,
  REDIRECT_URL,
  startSignIn,
  webConfig,
} from './appworld.js';

describe('app', () => {
  test('refresh returns rotated refresh token', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    const original = signedIn.tokens.refreshToken ?? '';
    const refreshed = await world.app.refresh(original, signedIn.caller.subject);
    expect(refreshed.refreshToken).toBeTruthy();
    expect(refreshed.refreshToken).not.toBe(original);
    expect(refreshed.accessToken).not.toBe(signedIn.tokens.accessToken);
    await expect(world.app.refresh(original, signedIn.caller.subject)).rejects.toMatchObject({
      code: 'invalid_grant',
      status: 400,
    });
    await expect(world.app.refresh('', signedIn.caller.subject)).rejects.toBeInstanceOf(IsisError);
    await expect(world.app.refresh(refreshed.refreshToken ?? '', '')).rejects.toBeInstanceOf(
      IsisError,
    );
  });

  test('refresh keeps the old refresh token when none is rotated', async () => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
    const unrotated: FetchLike = async (input, init) => {
      const response = await fake.fetch(input, init);
      if (
        !(init?.body instanceof URLSearchParams) ||
        init.body.get('grant_type') !== 'refresh_token'
      ) {
        return response;
      }
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json(
        Object.fromEntries(Object.entries(body).filter(([name]) => name !== 'refresh_token')),
      );
    };
    const app = (await fake.connect({ fetch: unrotated })).app(webConfig());
    const { location, cookie } = await startSignIn(app);
    const signedIn = await app.complete(
      callbackFor(fake.authorize(location, ada), cookie),
      new Headers(),
    );
    const original = signedIn.tokens.refreshToken ?? '';
    const refreshed = await app.refresh(original, signedIn.caller.subject);
    expect(refreshed.refreshToken).toBe(original);
    expect(refreshed.accessToken).not.toBe(signedIn.tokens.accessToken);
  });

  test('sign-out URL carries hint and redirect', async () => {
    const { app } = await newAppWorld();
    const target = new URL(app.signOutUrl('id-token', 'https://app.example.com/bye', 'xyz'));
    expect(target.pathname).toBe('/oauth2/logout');
    expect(Object.fromEntries(target.searchParams)).toEqual({
      client_id: 'web',
      id_token_hint: 'id-token',
      post_logout_redirect_uri: 'https://app.example.com/bye',
      state: 'xyz',
    });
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

describe('userInfo', () => {
  test('needs an access token and the expected subject', async () => {
    const { app } = await newAppWorld();
    await expect(app.userInfo('', 'user-1')).rejects.toBeInstanceOf(IsisError);
    await expect(app.userInfo('access', '')).rejects.toBeInstanceOf(IsisError);
  });

  test('needs an advertised userinfo_endpoint', async () => {
    const { app } = await newAppWorld();
    await expect(app.userInfo('access', 'user-1')).rejects.toBeInstanceOf(UserInfoUnavailableError);
  });

  test('uses the discovered endpoint and keeps the whole frozen response', async () => {
    const fake = await FakeIssuer.create();
    const endpoint = `${fake.url}/oauth2/userinfo`;
    const fetch: FetchLike = async (input, init) => {
      if (String(input) === endpoint) {
        return Response.json({ sub: 'user-1', nickname: 'ada' });
      }
      const response = await fake.fetch(input, init);
      return String(input).endsWith('/.well-known/openid-configuration')
        ? Response.json({ ...((await response.json()) as object), userinfo_endpoint: endpoint })
        : response;
    };
    const app = (await fake.connect({ fetch })).app(webConfig());
    const info = await app.userInfo('access', 'user-1');
    expect(info).toMatchObject({ subject: 'user-1', groups: [], groupsStated: false });
    expect(info.claims.nickname).toBe('ada');
    expect(Object.isFrozen(info.claims)).toBe(true);
  });
});

describe('public types', () => {
  test('the verified claims type is exported', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    const claims: Claims = signedIn.caller.claims;
    expect(claims.sub).toBe('user-1');
  });
});
