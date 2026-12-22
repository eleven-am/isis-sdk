import { base64url, decodeJwt } from 'jose';
import { describe, expect, test } from 'vitest';
import { clientSecret } from '../src/index.js';
import type { Caller } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { ORIGIN, RESOURCE_URI } from './helpers.js';

const REDIRECT_URL = 'https://app.example.com/callback';

const bare: Caller = {
  claims: {},
  subject: 'user-1',
  kind: 'user',
  credential: 'oauth',
  scopes: [],
  groups: [],
  groupsStated: false,
};

const ada = {
  subject: 'user-1',
  sessionId: 'sid-1',
  email: 'ada@example.com',
  emailVerified: true,
};

function bitLength(modulus: string): number {
  const bytes = base64url.decode(modulus);
  return (bytes.length - 1) * 8 + (32 - Math.clz32(bytes[0] ?? 0));
}

describe('fake issuer fidelity', () => {
  test('omits empty claims the way isis does', async () => {
    const fake = await FakeIssuer.create();
    const claims = decodeJwt(await fake.assertionFor(ORIGIN, bare));
    for (const name of ['client_id', 'scope', 'email', 'email_verified', 'name', 'groups']) {
      expect(claims, name).not.toHaveProperty(name);
    }
    const withEmptyGroups = decodeJwt(await fake.assertionFor(ORIGIN, { ...bare, groups: [] }));
    expect(withEmptyGroups).not.toHaveProperty('groups');
    const withGroups = decodeJwt(await fake.assertionFor(ORIGIN, { ...bare, groups: ['staff'] }));
    expect(withGroups.groups).toEqual(['staff']);
  });

  test('access tokens always carry scope, groups and client id', async () => {
    const fake = await FakeIssuer.create();
    const claims = decodeJwt(await fake.accessToken({ resource: RESOURCE_URI, caller: bare }));
    expect(claims.scope).toBe('');
    expect(claims.groups).toEqual([]);
    expect(claims).toHaveProperty('client_id');
    expect(claims).not.toHaveProperty('credential');
  });

  test('assertions always carry email_verified for people', async () => {
    const fake = await FakeIssuer.create();
    const person: Caller = {
      ...bare,
      credential: 'session',
      person: { email: 'ada@example.com', emailVerified: false },
    };
    expect(decodeJwt(await fake.assertionFor(ORIGIN, person)).email_verified).toBe(false);
    const noEmail = decodeJwt(
      await fake.assertionFor(ORIGIN, {
        ...person,
        person: { name: 'Ada', emailVerified: false },
      }),
    );
    expect(noEmail).not.toHaveProperty('email');
    expect(noEmail.email_verified).toBe(false);
  });

  test('service token subject is the service id', async () => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'svc_abc123', secret: 's3cret' });
    const issuer = await fake.connect();
    const service = issuer.service({ clientId: 'svc_abc123', auth: clientSecret('s3cret') });
    const token = await service.tokenSource(RESOURCE_URI, 'read').token();
    const claims = decodeJwt(token.accessToken);
    expect(claims).toMatchObject({
      sub: 'abc123',
      client_id: 'svc_abc123',
      subject_type: 'service',
    });
  });

  test('signing keys look like isis keys', async () => {
    const fake = await FakeIssuer.create();
    const response = await fake.fetch(`${fake.url}/.well-known/jwks.json`);
    const { keys } = (await response.json()) as { keys: { kid: string; n: string }[] };
    expect(keys).toHaveLength(1);
    for (const key of keys) {
      expect(bitLength(key.n)).toBe(3072);
      expect(key.kid).toMatch(
        /^isis-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
    }
  });

  describe('id token claims follow the granted scopes', () => {
    const cases: Record<string, { scopes: string[]; present: string[]; absent: string[] }> = {
      profile: {
        scopes: ['profile'],
        present: ['name', 'given_name', 'family_name'],
        absent: ['email', 'email_verified', 'groups'],
      },
      email: {
        scopes: ['email'],
        present: ['email', 'email_verified'],
        absent: ['name', 'given_name', 'groups'],
      },
      groups: { scopes: ['groups'], present: ['groups'], absent: ['email', 'name'] },
      none: { scopes: [], present: [], absent: ['email', 'name', 'groups', 'given_name'] },
    };
    test.each(Object.entries(cases))('%s', async (_name, expected) => {
      const fake = await FakeIssuer.create();
      fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
      const issuer = await fake.connect();
      const app = issuer.app({
        clientId: 'web',
        auth: clientSecret('s3cret'),
        redirectUrl: REDIRECT_URL,
        scopes: expected.scopes,
        stateKey: new Uint8Array(32).fill(1),
      });
      const cookies: string[] = [];
      const location = await app.signIn({ append: (_header, value) => cookies.push(value) });
      const login = {
        ...ada,
        name: 'Ada Lovelace',
        givenName: 'Ada',
        familyName: 'Lovelace',
        groups: ['staff'],
      };
      const callback = new Request(fake.authorize(location, login), {
        headers: { cookie: cookies[0]?.split(';')[0] ?? '' },
      });
      const signedIn = await app.complete(callback, { append: () => undefined });
      const claims = decodeJwt(signedIn.idToken);
      for (const claim of expected.present) {
        expect(claims, claim).toHaveProperty(claim);
      }
      for (const claim of expected.absent) {
        expect(claims, claim).not.toHaveProperty(claim);
      }
    });
  });
});
