import { describe, expect, test } from 'vitest';
import { clientSecret } from '@eleven-am/isis-sdk';
import {
  callbackRequest,
  issuerFor,
  openBrowser,
  scope,
  stackAvailable,
  stackOf,
} from './harness.js';

const STATE_KEY = new Uint8Array(32).fill(8);

describe.skipIf(!stackAvailable)('token exchange', () => {
  test('delegates a signed-in user token to another API', async () => {
    const stack = stackOf();
    const { world } = stack;
    const issuer = await issuerFor(world);
    const { web } = world.applications;
    const app = issuer.app({
      clientId: web.client_id,
      auth: clientSecret(web.client_secret),
      redirectUrl: world.origins.web_redirect,
      scopes: ['profile', scope(world, 'other.read')],
      stateKey: STATE_KEY,
    });
    const browser = await openBrowser(stack);
    try {
      const headers = new Headers();
      const authorization = new URL(await app.signIn(headers));
      authorization.searchParams.set('resource', world.resources.other.uri);
      const callbackUrl = await browser.browse(authorization.href, world.origins.web_redirect);
      const signedIn = await app.complete(callbackRequest(callbackUrl, headers), new Headers());

      const actor = issuer.service({
        clientId: world.resources.other.client_id,
        auth: clientSecret(world.resources.other.client_secret),
      });
      const targetScope = scope(world, 'target.read');
      const exchanged = await actor.exchange(
        signedIn.tokens.accessToken,
        world.resources.target.uri,
        targetScope,
      );
      const target = issuer.resource({
        uri: world.resources.target.uri,
        introspection: {
          clientId: world.resources.target.client_id,
          auth: clientSecret(world.resources.target.client_secret),
        },
      });
      const caller = await target.verify({
        headers: new Headers({ authorization: `Bearer ${exchanged.accessToken}` }),
        method: 'GET',
        url: '/things',
      });
      expect(caller).toMatchObject({
        subject: signedIn.caller.subject,
        kind: 'user',
        actor: world.resources.other.client_id,
      });
      expect(caller.scopes).toContain(targetScope);
    } finally {
      await browser.close();
    }
  });
});
