import { afterEach, describe, expect, test } from 'vitest';
import {
  expectStatus,
  issuerFor,
  send,
  sendThroughEnvoy,
  stackAvailable,
  stackOf,
  Upstream,
} from './harness.js';
import { ADMIN_EMAIL } from './world.js';

describe.skipIf(!stackAvailable)('gate through Envoy', () => {
  let upstream: Upstream | undefined;

  afterEach(async () => {
    await upstream?.close();
    upstream = undefined;
  });

  test('Envoy delivers a verifiable assertion for a person', async () => {
    const { world } = stackOf();
    upstream = await Upstream.start(world, await issuerFor(world));
    const reply = await sendThroughEnvoy(world, world.applications.plain.host, '/photos', {
      authorization: `Bearer ${world.admin.user_key}`,
    });
    await expectStatus(reply, 200);
    const { caller } = await upstream.next();
    expect(caller).toMatchObject({
      kind: 'user',
      credential: 'user_key',
      person: { email: ADMIN_EMAIL, emailVerified: true },
    });
  });

  test('Envoy refuses an anonymous request', async () => {
    const { world } = stackOf();
    const reply = await sendThroughEnvoy(world, world.applications.plain.host, '/photos');
    await expectStatus(reply, 401);
  });

  test('the upstream refuses forged headers that bypass the proxy', async () => {
    const { world } = stackOf();
    upstream = await Upstream.start(world, await issuerFor(world));
    const reply = await send(
      `http://127.0.0.1:${world.origins.upstream_address.split(':')[1]}/photos`,
      {
        host: world.applications.plain.host,
        'x-isis-user-id': 'someone',
        'x-isis-subject-type': 'user',
        'x-isis-scopes': 'admin',
      },
    );
    await expectStatus(reply, 401);
    expect(upstream.count()).toBe(0);
  });
});
