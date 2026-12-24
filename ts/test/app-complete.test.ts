import { describe, expect, test } from 'vitest';
import {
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
});
