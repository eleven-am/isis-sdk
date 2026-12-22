import { describe, expect, test } from 'vitest';
import type { LogoutNotice } from '../src/index.js';
import { newAppWorld } from './appworld.js';
import { userCaller } from './helpers.js';

function logoutRequest(token: string, init: RequestInit = {}): Request {
  return new Request('https://app.example.com/backchannel', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ logout_token: token }),
    ...init,
  });
}

describe('back-channel logout', () => {
  test('delivers verified notice', async () => {
    const { app, fake } = await newAppWorld();
    const notices: LogoutNotice[] = [];
    const handler = app.backChannelLogout((notice) => {
      notices.push(notice);
    });
    const response = await handler(
      logoutRequest(
        await fake.logoutToken({ clientId: 'web', subject: 'user-1', sessionId: 'sid-1' }),
      ),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatchObject({ subject: 'user-1', sessionId: 'sid-1' });
    expect(notices[0]?.tokenId).toBeTruthy();
  });

  test('accepts session-only tokens', async () => {
    const { app, fake } = await newAppWorld();
    const notices: LogoutNotice[] = [];
    const handler = app.backChannelLogout((notice) => {
      notices.push(notice);
    });
    const response = await handler(
      logoutRequest(await fake.logoutToken({ clientId: 'web', sessionId: 'sid-1' })),
    );
    expect(response.status).toBe(200);
    expect(notices).toEqual([{ sessionId: 'sid-1', tokenId: expect.any(String) as string }]);
  });

  test('accepts subject-only tokens', async () => {
    const { app, fake } = await newAppWorld();
    const notices: LogoutNotice[] = [];
    const handler = app.backChannelLogout((notice) => {
      notices.push(notice);
    });
    const response = await handler(
      logoutRequest(await fake.logoutToken({ clientId: 'web', subject: 'user-1' })),
    );
    expect(response.status).toBe(200);
    expect(notices).toEqual([{ subject: 'user-1', tokenId: expect.any(String) as string }]);
  });

  test('refuses invalid tokens', async () => {
    const { app, fake } = await newAppWorld();
    const cases: Record<string, string> = {
      'nonce present': await fake.logoutToken({
        clientId: 'web',
        subject: 'user-1',
        withNonce: true,
      }),
      'no event': await fake.logoutToken({ clientId: 'web', subject: 'user-1', noEvent: true }),
      'no sub or sid': await fake.logoutToken({ clientId: 'web' }),
      'wrong audience': await fake.logoutToken({ clientId: 'other', subject: 'user-1' }),
      'not a logout': await fake.assertionFor('web', userCaller()),
      'missing token': '',
    };
    for (const [name, token] of Object.entries(cases)) {
      let delivered = false;
      const handler = app.backChannelLogout(() => {
        delivered = true;
      });
      const response = await handler(logoutRequest(token));
      expect(response.status, name).toBe(400);
      expect(response.headers.get('content-type'), name).toContain('application/json');
      expect(await response.json(), name).toEqual({ error: 'invalid_request' });
      expect(delivered, name).toBe(false);
    }
  });

  test('refuses a token sent without a form content type or past the body limit', async () => {
    const { app, fake } = await newAppWorld();
    let delivered = false;
    const handler = app.backChannelLogout(() => {
      delivered = true;
    });
    const token = await fake.logoutToken({ clientId: 'web', subject: 'user-1' });
    const wrongType = logoutRequest(token, { headers: { 'content-type': 'application/json' } });
    expect((await handler(wrongType)).status).toBe(400);
    const oversized = logoutRequest(token, {
      body: new URLSearchParams({ logout_token: token, padding: 'x'.repeat(70 * 1024) }),
    });
    expect((await handler(oversized)).status).toBe(400);
    expect(delivered).toBe(false);
  });

  test('reports handler failure and wrong method', async () => {
    const { app, fake } = await newAppWorld();
    const failing = app.backChannelLogout(() => {
      throw new Error('store down');
    });
    const failed = await failing(
      logoutRequest(await fake.logoutToken({ clientId: 'web', subject: 'user-1' })),
    );
    expect(failed.status).toBe(500);
    expect(failed.headers.get('cache-control')).toBe('no-store');
    const wrongMethod = await failing(new Request('https://app.example.com/backchannel'));
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get('allow')).toBe('POST');
    expect(wrongMethod.headers.get('cache-control')).toBe('no-store');
  });

  test('answers 503 while the issuer keys are unavailable', async () => {
    const { app, fake } = await newAppWorld();
    const token = await fake.logoutToken({ clientId: 'web', subject: 'user-1' });
    fake.close();
    const response = await app.backChannelLogout(() => undefined)(logoutRequest(token));
    expect(response.status).toBe(503);
  });
});
