import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  InvalidReturnToError,
  IsisError,
  IssuerMismatchError,
  NonceMismatchError,
  OAuthError,
  StateMismatchError,
} from '../src/index.js';
import type { FetchLike } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import {
  ada,
  callbackFor,
  completeSignIn,
  FLOW_COOKIE,
  ManualClock,
  newAppWorld,
  REDIRECT_URL,
  STATE_KEY,
  startSignIn,
  tampered,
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

  test('complete exchanges code and verifies id token', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app, { returnTo: '/dashboard' });
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    expect(signedIn).toMatchObject({
      returnTo: '/dashboard',
      sessionId: 'sid-1',
      tokens: { tokenType: 'bearer' },
    });
    expect(signedIn.idToken).toBeTruthy();
    expect(signedIn.tokens.refreshToken).toBeTruthy();
    expect(signedIn.caller).toMatchObject({
      subject: 'user-1',
      kind: 'user',
      credential: 'session',
      clientId: 'web',
      groups: ['staff'],
      person: { email: 'ada@example.com', emailVerified: true, name: 'Ada Lovelace' },
    });
  });

  test('complete accepts a callback request carrying the flow cookie', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const request = new Request(world.fake.authorize(location, ada), {
      headers: { cookie: `other=1; ${FLOW_COOKIE}=${cookie}; trailing=2` },
    });
    const signedIn = await world.app.complete(request, new Headers());
    expect(signedIn.caller.subject).toBe('user-1');
  });

  test('sign-in leaves resource scopes empty on the caller', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    expect(signedIn.caller.scopes).toEqual([]);
    expect(signedIn.scopes.join(' ')).toBe('openid profile email groups offline_access');
  });

  test('complete clears the flow cookie', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const headers = new Headers();
    await completeSignIn(world, world.fake.authorize(location, ada), cookie, headers);
    const cleared = headers.get('set-cookie') ?? '';
    expect(cleared.startsWith(`${FLOW_COOKIE}=;`)).toBe(true);
    expect(cleared).toContain('Max-Age=0');
  });

  test('complete keeps the flow cookie until the state matches', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const target = world.fake.authorize(location, ada);
    const headers = new Headers();
    const forged = tampered(target, (query) => {
      query.set('state', `forged${query.get('state')}`);
    });
    await expect(completeSignIn(world, forged, cookie, headers)).rejects.toBeInstanceOf(
      StateMismatchError,
    );
    expect(headers.get('set-cookie')).toBeNull();
    await expect(completeSignIn(world, target, cookie)).resolves.toMatchObject({
      sessionId: 'sid-1',
    });
  });

  test('complete rejects an expired flow cookie', async () => {
    const clock = new ManualClock();
    const world = await newAppWorld({ now: clock.now });
    const { location, cookie } = await startSignIn(world.app);
    const target = world.fake.authorize(location, ada);
    clock.advance(11 * 60_000);
    await expect(completeSignIn(world, target, cookie)).rejects.toBeInstanceOf(StateMismatchError);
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

  describe('complete rejects broken callbacks', () => {
    const cases = [
      {
        name: 'state mismatch',
        change: (query: URLSearchParams) => {
          query.set('state', 'forged');
        },
        want: StateMismatchError,
      },
      {
        name: 'issuer mismatch',
        change: (query: URLSearchParams) => {
          query.set('iss', 'https://evil.example');
        },
        want: IssuerMismatchError,
      },
      {
        name: 'issuer missing',
        change: (query: URLSearchParams) => {
          query.delete('iss');
        },
        want: IssuerMismatchError,
      },
      {
        name: 'nonce mismatch',
        login: { subject: 'user-1', sessionId: 'sid-1', nonce: 'replayed' },
        change: () => undefined,
        want: NonceMismatchError,
      },
    ];
    for (const entry of cases) {
      test(entry.name, async () => {
        const world = await newAppWorld();
        const { location, cookie } = await startSignIn(world.app);
        const target = tampered(world.fake.authorize(location, entry.login ?? ada), entry.change);
        await expect(completeSignIn(world, target, cookie)).rejects.toBeInstanceOf(entry.want);
      });
    }

    test('callback without a code', async () => {
      const world = await newAppWorld();
      const { location, cookie } = await startSignIn(world.app);
      const target = tampered(world.fake.authorize(location, ada), (query) => {
        query.delete('code');
      });
      await expect(completeSignIn(world, target, cookie)).rejects.toMatchObject({
        code: 'invalid_response',
      });
    });
  });

  test('complete rejects missing or foreign flow cookie', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const target = world.fake.authorize(location, ada);
    await expect(completeSignIn(world, target, undefined)).rejects.toBeInstanceOf(
      StateMismatchError,
    );
    const forged = `${cookie.slice(0, -3)}AAA`;
    await expect(completeSignIn(world, target, forged)).rejects.toBeInstanceOf(StateMismatchError);
  });

  test('complete surfaces authorization errors', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const state = new URL(location).searchParams.get('state') ?? '';
    const target = `${REDIRECT_URL}?error=access_denied&error_description=no&state=${state}&iss=${encodeURIComponent(world.fake.url)}`;
    await expect(completeSignIn(world, target, cookie)).rejects.toMatchObject({
      code: 'access_denied',
      description: 'no',
    });
    await expect(completeSignIn(world, target, cookie)).rejects.toBeInstanceOf(OAuthError);
  });

  test('complete accepts missing issuer when not advertised', async () => {
    const fake = await FakeIssuer.create();
    fake.omitIssuerParameter();
    fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
    const app = (await fake.connect()).app({
      ...webConfig(),
      stateKey: Uint8Array.of(9, ...STATE_KEY.slice(1)),
    });
    const { location, cookie } = await startSignIn(app);
    const signedIn = await app.complete(
      callbackFor(fake.authorize(location, ada), cookie),
      new Headers(),
    );
    expect(signedIn.caller.subject).toBe('user-1');
  });

  async function appBehind(alter: (body: Record<string, unknown>) => Record<string, unknown>) {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
    const altered: FetchLike = async (input, init) => {
      const response = await fake.fetch(input, init);
      const isCodeGrant =
        init?.body instanceof URLSearchParams &&
        init.body.get('grant_type') === 'authorization_code';
      return isCodeGrant
        ? Response.json(alter((await response.json()) as Record<string, unknown>))
        : response;
    };
    const app = (await fake.connect({ fetch: altered })).app(webConfig());
    const { location, cookie } = await startSignIn(app);
    return app.complete(callbackFor(fake.authorize(location, ada), cookie), new Headers());
  }

  test('complete rejects an id token whose signature does not verify', async () => {
    await expect(
      appBehind((body) => ({ ...body, id_token: `${String(body.id_token).slice(0, -6)}AAAAAA` })),
    ).rejects.toMatchObject({ reason: 'bad_signature' });
  });

  test('complete rejects an access token that does not match at_hash', async () => {
    await expect(
      appBehind((body) => ({ ...body, access_token: 'swapped-access-token' })),
    ).rejects.toMatchObject({ reason: 'malformed' });
  });

  test('complete rejects a token response without an id token', async () => {
    await expect(
      appBehind((body) =>
        Object.fromEntries(Object.entries(body).filter(([name]) => name !== 'id_token')),
      ),
    ).rejects.toMatchObject({ code: 'invalid_response' });
  });

  test('refresh returns rotated refresh token', async () => {
    const world = await newAppWorld();
    const { location, cookie } = await startSignIn(world.app);
    const signedIn = await completeSignIn(world, world.fake.authorize(location, ada), cookie);
    const original = signedIn.tokens.refreshToken ?? '';
    const refreshed = await world.app.refresh(original);
    expect(refreshed.refreshToken).toBeTruthy();
    expect(refreshed.refreshToken).not.toBe(original);
    expect(refreshed.accessToken).not.toBe(signedIn.tokens.accessToken);
    await expect(world.app.refresh(original)).rejects.toMatchObject({
      code: 'invalid_grant',
      status: 400,
    });
    await expect(world.app.refresh('')).rejects.toBeInstanceOf(IsisError);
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
    const refreshed = await app.refresh(original);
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
