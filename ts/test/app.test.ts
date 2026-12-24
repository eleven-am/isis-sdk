import { describe, expect, test } from 'vitest';
import {
  AMR_MULTI_FACTOR,
  AMR_PASSWORD,
  clientSecret,
  InvalidAcrValuesError,
  InvalidReturnToError,
  IsisError,
  IssuerMismatchError,
  NonceMismatchError,
  OAuthError,
  publicClient,
  standardProfile,
  StateMismatchError,
  UserInfoUnavailableError,
} from '../src/index.js';
import type { Claims } from '../src/index.js';
import type { FetchLike, SignInOptions } from '../src/index.js';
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
      tokens: { tokenType: 'Bearer' },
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
