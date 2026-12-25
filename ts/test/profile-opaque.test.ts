import { describe, expect, test } from 'vitest';
import { clientSecret, PROFILE_ISIS } from '../src/index.js';
import type { Profile } from '../src/index.js';
import { bearerRequest, RESOURCE_URI } from './helpers.js';
import { connected, expectReason, keycloak } from './profileworld.js';

describe('opaque tokens', () => {
  async function opaqueResource(profile: Profile) {
    const { fake, issuer } = await connected(profile);
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    fake.setIntrospection((token) =>
      token === 'opaque-token'
        ? {
            active: true,
            iss: fake.url,
            aud: [RESOURCE_URI],
            sub: 'user-1',
            client_id: 'mobile',
            scope: 'read',
            subject_type: 'user',
          }
        : { active: false },
    );
    const resource = issuer.resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    return { fake, resource };
  }

  test.each([
    ['isis', PROFILE_ISIS],
    ['standard', keycloak()],
  ])('accepted through introspection under the %s profile', async (_name, profile) => {
    const { fake, resource } = await opaqueResource(profile);
    await expect(resource.verify(bearerRequest('opaque-token'))).resolves.toMatchObject({
      subject: 'user-1',
      credential: 'oauth',
      scopes: ['read'],
    });
    expect(fake.requests.at(-1)?.form.get('token')).toBe('opaque-token');
    await expectReason(resource.verify(bearerRequest('revoked-token')), 'inactive');
  });

  test('a DPoP scheme for an unbound opaque token is refused', async () => {
    const { resource } = await opaqueResource(keycloak());
    const request = new Request(`${RESOURCE_URI}/things`, {
      headers: { authorization: 'DPoP opaque-token' },
    });
    await expectReason(resource.verify(request), 'sender_constrained');
  });

  test('standard introspection requires an audience and tolerates a missing iss', async () => {
    const { fake, issuer } = await connected(keycloak());
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    const resource = issuer.resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    fake.setIntrospection(() => ({ active: true, sub: 'u', aud: RESOURCE_URI }));
    await expect(resource.verify(bearerRequest('opaque-token'))).resolves.toMatchObject({
      subject: 'u',
    });
    fake.setIntrospection(() => ({ active: true, sub: 'u' }));
    await expectReason(resource.verify(bearerRequest('opaque-token')), 'wrong_aud');
    fake.setIntrospection(() => ({
      active: true,
      sub: 'u',
      aud: RESOURCE_URI,
      iss: 'https://evil',
    }));
    await expectReason(resource.verify(bearerRequest('opaque-token')), 'wrong_iss');
  });
});
