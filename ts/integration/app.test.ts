import { createServer } from 'node:http';
import { describe, expect, test } from 'vitest';
import { clientSecret, publicClient } from '@eleven-am/isis-sdk';
import type { LogoutNotice } from '@eleven-am/isis-sdk';
import { toNodeHandler } from '@eleven-am/isis-sdk/node';
import {
  closeServer,
  callbackRequest,
  issuerFor,
  listen,
  openBrowser,
  stackAvailable,
  stackOf,
} from './harness.js';
import { ADMIN_EMAIL } from './world.js';

const STATE_KEY = new Uint8Array(32).fill(7);
const BACK_CHANNEL_PATH = '/backchannel';
const NOTICE_TIMEOUT_MS = 40_000;

describe.skipIf(!stackAvailable)('application', () => {
  test('signs in, refreshes with rotation, signs out and receives the back-channel notice', async () => {
    const stack = stackOf();
    const { world } = stack;
    const issuer = await issuerFor(world);
    const { web } = world.applications;
    const app = issuer.app({
      clientId: web.client_id,
      auth: clientSecret(web.client_secret),
      redirectUrl: world.origins.web_redirect,
      scopes: ['profile', 'email', 'groups', 'offline_access'],
      stateKey: STATE_KEY,
    });

    let announce: (notice: LogoutNotice) => void = () => undefined;
    const arrived = new Promise<LogoutNotice>((resolve) => {
      announce = resolve;
    });
    const endSessions = app.backChannelLogout((notice) => {
      announce(notice);
    });
    const server = createServer(
      toNodeHandler((request) =>
        new URL(request.url).pathname === BACK_CHANNEL_PATH
          ? endSessions(request)
          : new Response('not found', { status: 404 }),
      ),
    );
    const [appsHost, appsPort] = world.origins.apps_address.split(':') as [string, string];
    await listen(server, Number(appsPort), appsHost);
    const browser = await openBrowser(stack);
    try {
      const headers = new Headers();
      const authorization = await app.signIn(headers, { returnTo: '/dashboard' });
      const callbackUrl = await browser.browse(authorization, world.origins.web_redirect);
      const signedIn = await app.complete(callbackRequest(callbackUrl, headers), new Headers());
      expect(signedIn.returnTo).toBe('/dashboard');
      expect(signedIn.sessionId).not.toBe('');
      expect(signedIn.caller.person?.email).toBe(ADMIN_EMAIL);
      expect(signedIn.caller.credential).toBe('session');
      const info = await app.userInfo(signedIn.tokens.accessToken, signedIn.caller.subject);
      expect(info.person?.email).toBe(ADMIN_EMAIL);
      expect(info.groups).toEqual(signedIn.caller.groups);
      expect(info.groupsStated).toBe(signedIn.caller.groupsStated);
      const firstRefresh = signedIn.tokens.refreshToken;
      expect(firstRefresh).toBeTruthy();

      const refreshed = await app.refresh(firstRefresh ?? '', signedIn.caller.subject);
      expect(refreshed.refreshToken).toBeTruthy();
      expect(refreshed.accessToken).not.toBe(signedIn.tokens.accessToken);
      await expect(app.refresh(firstRefresh ?? '', signedIn.caller.subject)).rejects.toThrow();

      const signOut = app.signOutUrl(signedIn.idToken, world.origins.web_post_logout, 'bye');
      const landed = await browser.browse(signOut, world.origins.web_post_logout);
      expect(landed).toContain('state=bye');
      expect(await browser.signedIn()).toBe(false);

      const notice = await Promise.race([
        arrived,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => {
            reject(new Error('no back-channel logout notice arrived'));
          }, NOTICE_TIMEOUT_MS);
        }),
      ]);
      expect(notice).toMatchObject({
        sessionId: signedIn.sessionId,
        subject: signedIn.caller.subject,
      });
    } finally {
      await browser.close();
      await closeServer(server);
    }
  });

  test('signs a public client in with PKCE only and refreshes', async () => {
    const stack = stackOf();
    const { world } = stack;
    const issuer = await issuerFor(world);
    const app = issuer.app({
      clientId: world.applications.public.client_id,
      auth: publicClient(),
      redirectUrl: world.origins.web_redirect,
      scopes: ['email', 'offline_access'],
      stateKey: STATE_KEY,
    });
    const browser = await openBrowser(stack);
    try {
      const headers = new Headers();
      const authorization = await app.signIn(headers);
      const callbackUrl = await browser.browse(authorization, world.origins.web_redirect);
      const signedIn = await app.complete(callbackRequest(callbackUrl, headers), new Headers());
      expect(signedIn.caller.person?.email).toBe(ADMIN_EMAIL);
      const refreshed = await app.refresh(
        signedIn.tokens.refreshToken ?? '',
        signedIn.caller.subject,
      );
      expect(refreshed.accessToken).not.toBe(signedIn.tokens.accessToken);
    } finally {
      await browser.close();
    }
  });
});
