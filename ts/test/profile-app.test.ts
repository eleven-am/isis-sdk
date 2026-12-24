import { describe, expect, test } from 'vitest';
import { EndSessionUnavailableError, standardProfile } from '../src/index.js';
import type { FakeIssuerOptions } from '../src/testing/index.js';
import { ada, callbackFor, newAppWorld, startSignIn } from './appworld.js';

describe('app under the profiles', () => {
  async function standardWorld(options: FakeIssuerOptions = {}) {
    return newAppWorld(options, { profile: standardProfile({ accessTokenTypes: ['JWT'] }) });
  }

  async function signIn(world: Awaited<ReturnType<typeof newAppWorld>>) {
    const { location, cookie } = await startSignIn(world.app);
    return world.app.complete(
      callbackFor(world.fake.authorize(location, ada), cookie),
      new Headers(),
    );
  }

  test('a standard sign-in without sid succeeds and carries no session id', async () => {
    const signedIn = await signIn(await standardWorld({ withoutSessionId: true }));
    expect(signedIn.sessionId).toBeUndefined();
    expect(signedIn.caller).toMatchObject({
      subject: 'user-1',
      credential: 'session',
      groups: ['staff'],
    });
  });

  test('a standard sign-in with a null sid carries no session id', async () => {
    const signedIn = await signIn(await standardWorld({ nullSessionId: true }));
    expect(signedIn.sessionId).toBeUndefined();
    expect(signedIn.caller).toMatchObject({ subject: 'user-1' });
  });

  test('an isis sign-in with a null sid is refused', async () => {
    await expect(signIn(await newAppWorld({ nullSessionId: true }))).rejects.toMatchObject({
      reason: 'malformed',
    });
  });

  test('a standard sign-in with sid carries it', async () => {
    expect((await signIn(await standardWorld())).sessionId).toBe('sid-1');
  });

  test('an isis sign-in without sid is refused', async () => {
    await expect(signIn(await newAppWorld({ withoutSessionId: true }))).rejects.toMatchObject({
      reason: 'malformed',
    });
  });

  test.each(['ES256', 'EdDSA'] as const)(
    'a standard sign-in verifies a %s ID token',
    async (algorithm) => {
      const world = await newAppWorld(
        { signingAlgorithm: algorithm },
        { profile: standardProfile({ accessTokenTypes: ['JWT'], algorithms: [algorithm] }) },
      );
      expect((await signIn(world)).caller.subject).toBe('user-1');
    },
  );

  test('an ID token signed outside the profile algorithms is refused', async () => {
    const world = await newAppWorld(
      { signingAlgorithm: 'ES256' },
      { profile: standardProfile({ accessTokenTypes: ['JWT'], algorithms: ['RS256'] }) },
    );
    await expect(signIn(world)).rejects.toBeDefined();
  });

  test('signing out without an end_session_endpoint throws the typed error', async () => {
    const world = await newAppWorld({ omitEndSession: true });
    expect(() => world.app.signOutUrl('id', 'https://app.example.com/bye', 's')).toThrow(
      EndSessionUnavailableError,
    );
  });

  test('back-channel logout is available under the standard profile', async () => {
    const world = await standardWorld();
    const notices: string[] = [];
    const handler = world.app.backChannelLogout((notice) => {
      notices.push(notice.sessionId ?? '');
    });
    const token = await world.fake.logoutToken({ clientId: 'web', sessionId: 'sid-9' });
    const response = await handler(
      new Request('https://app.example.com/backchannel', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ logout_token: token }),
      }),
    );
    expect(response.status).toBe(200);
    expect(notices).toEqual(['sid-9']);
  });
});
