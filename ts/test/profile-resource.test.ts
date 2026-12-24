import { describe, expect, test } from 'vitest';
import { InvalidTokenError, PROFILE_ISIS, standardProfile } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { bearerRequest, RESOURCE_URI } from './helpers.js';
import { connected, expectReason, keycloak } from './profileworld.js';

describe('resource under the standard profile', () => {
  test('reads scp lists, a nested groups path and treats sub equal to client_id as a service', async () => {
    const { fake, issuer } = await connected(keycloak());
    const resource = issuer.resource({ uri: RESOURCE_URI });
    const token = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: '',
      claims: {
        sub: 'user-5',
        client_id: 'web',
        scp: ['read', 'write'],
        realm_access: { roles: ['admin'] },
        credential: 'user_key',
        subject_type: 'service',
        service_name: 'ignored',
      },
    });
    const caller = await resource.verify(bearerRequest(token));
    expect(caller).toMatchObject({
      subject: 'user-5',
      kind: 'user',
      credential: 'oauth',
      scopes: ['read', 'write'],
      groups: ['admin'],
    });
    expect(caller.service).toBeUndefined();

    const machine = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: 'at+jwt',
      claims: { sub: 'robot', client_id: 'robot', scope: 'read' },
    });
    await expect(resource.verify(bearerRequest(machine))).rejects.toMatchObject({
      reason: 'wrong_typ',
    });
    const typed = await connected(standardProfile({ accessTokenTypes: ['at+jwt'] }));
    const service = await typed.issuer.resource({ uri: RESOURCE_URI }).verify(
      bearerRequest(
        await typed.fake.standardAccessToken({
          audience: RESOURCE_URI,
          claims: { sub: 'robot', client_id: 'robot', scp: 'read write' },
        }),
      ),
    );
    expect(service).toMatchObject({ kind: 'service', service: {}, scopes: ['read', 'write'] });
  });

  test('uses the configured audience instead of the resource URI', async () => {
    const { fake, issuer } = await connected(keycloak());
    const resource = issuer.resource({ uri: RESOURCE_URI, audience: 'api-audience' });
    const good = await fake.standardAccessToken({
      audience: 'api-audience',
      claims: { sub: 'u' },
      type: '',
    });
    const bad = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      claims: { sub: 'u' },
      type: '',
    });
    await expect(resource.verify(bearerRequest(good))).resolves.toMatchObject({ subject: 'u' });
    await expectReason(resource.verify(bearerRequest(bad)), 'wrong_aud');
  });

  test('refuses a token without an audience', async () => {
    const { fake, issuer } = await connected(keycloak());
    const token = await fake.sign('', { ...fake.standardClaims('', 60), aud: undefined, sub: 'u' });
    await expectReason(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
      'wrong_aud',
    );
  });

  test('refuses an algorithm outside the profile allowlist', async () => {
    const { fake, issuer } = await connected(keycloak({ algorithms: ['RS256'] }), {
      signingAlgorithm: 'ES256',
    });
    const token = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: '',
      claims: { sub: 'u' },
    });
    await expectReason(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
      'disallowed_alg',
    );
  });

  test('refuses an ES256 token under the isis profile', async () => {
    const { fake, issuer } = await connected(PROFILE_ISIS, { signingAlgorithm: 'ES256' });
    const token = await fake.standardAccessToken({ audience: RESOURCE_URI, claims: { sub: 'u' } });
    await expectReason(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
      'disallowed_alg',
    );
  });

  async function identityToken(fake: FakeIssuer, audience: string): Promise<string> {
    return fake.standardIDToken({ audience, claims: { sub: 'u', nonce: 'n-1' } });
  }

  test('refuses an ID token presented as an access token when only at+jwt is accepted', async () => {
    const { fake, issuer } = await connected(standardProfile({}));
    const resource = issuer.resource({ uri: RESOURCE_URI });
    await expectReason(
      resource.verify(bearerRequest(await identityToken(fake, RESOURCE_URI))),
      'wrong_typ',
    );
  });

  test.each([[['JWT']], [['at+jwt', 'JWT']]])(
    'accepts identity token claims once %j is accepted, keeping the audience rule',
    async (accessTokenTypes) => {
      const { fake, issuer } = await connected(standardProfile({ accessTokenTypes }));
      const resource = issuer.resource({ uri: RESOURCE_URI });
      await expectReason(
        resource.verify(bearerRequest(await identityToken(fake, 'web'))),
        'wrong_aud',
      );
      await expect(
        resource.verify(bearerRequest(await identityToken(fake, RESOURCE_URI))),
      ).resolves.toMatchObject({ subject: 'u' });
    },
  );

  test('refuses a logout token presented as an access token', async () => {
    const { fake, issuer } = await connected(standardProfile({ accessTokenTypes: ['at+jwt'] }));
    const token = await fake.logoutToken({ clientId: RESOURCE_URI, subject: 'u' });
    await expectReason(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
      'wrong_typ',
    );
  });

  test('accepts a media type in its application/ form', async () => {
    const { fake, issuer } = await connected(standardProfile({ accessTokenTypes: ['at+jwt'] }));
    const token = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: 'application/AT+JWT',
      claims: { sub: 'u' },
    });
    await expect(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
    ).resolves.toMatchObject({ subject: 'u' });
  });

  test('refuses a groups claim of the wrong shape', async () => {
    const { fake, issuer } = await connected(keycloak());
    const resource = issuer.resource({ uri: RESOURCE_URI });
    for (const claims of [{ realm_access: 'admin' }, { realm_access: { roles: 7 } }]) {
      const token = await fake.standardAccessToken({
        audience: RESOURCE_URI,
        type: '',
        claims: { sub: 'u', ...claims },
      });
      await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(InvalidTokenError);
    }
    const absent = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: '',
      claims: { sub: 'u' },
    });
    await expect(resource.verify(bearerRequest(absent))).resolves.toMatchObject({ groups: [] });
  });
});
