import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  IsisError,
  PROFILE_ISIS,
  standardProfile,
} from '../src/index.js';
import type { Profile } from '../src/index.js';
import { Profile as SealedProfile } from '../src/profile.js';
import { FakeIssuer } from '../src/testing/index.js';
import { bearerRequest, ORIGIN, RESOURCE_URI } from './helpers.js';

const IDP = 'https://idp.example.test';

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;

async function connected(profile: Profile) {
  const fake = await FakeIssuer.create();
  return { fake, issuer: await fake.connect({ profile }) };
}

function introspecting(issuer: Awaited<ReturnType<typeof connected>>['issuer']) {
  return issuer.resource({
    uri: RESOURCE_URI,
    introspection: { clientId: 'api', auth: clientSecret('api-secret') },
  });
}

describe('identity token claims on an access token', () => {
  test.each([
    ['isis', PROFILE_ISIS],
    ['standard', standardProfile({ accessTokenTypes: ['at+jwt'] })],
  ])('%s refuses nonce, at_hash and c_hash', async (_name, profile) => {
    const { fake, issuer } = await connected(profile);
    const resource = issuer.resource({ uri: RESOURCE_URI });
    for (const claim of ['nonce', 'at_hash', 'c_hash']) {
      const token = await fake.sign('at+jwt', {
        ...fake.standardClaims(RESOURCE_URI, 60),
        sub: 'u',
        subject_type: 'user',
        [claim]: 'x',
      });
      await expect(resource.verify(bearerRequest(token))).rejects.toMatchObject({
        reason: 'malformed',
      });
    }
  });
});

describe('profile construction', () => {
  test('a profile is opaque and frozen', () => {
    expect(Object.isFrozen(PROFILE_ISIS)).toBe(true);
    expect(() => new (SealedProfile as unknown as new (seal: symbol) => Profile)(Symbol())).toThrow(
      IsisError,
    );
  });

  test('createIssuer refuses an object that is not a built profile', () => {
    const forged = {
      name: 'standard',
      algorithms: ['none'],
      accessTokenTypes: ['JWT'],
      assertion: undefined,
      groupsPath: ['groups'],
      gateCredential: 'session',
    } as unknown as Profile;
    expect(() =>
      createIssuer({ issuer: IDP, jwksUri: `${IDP}/jwks` }, { profile: forged }),
    ).toThrow(/profile/);
  });
});

describe('empty audiences', () => {
  test('a gate needs an audience', async () => {
    const { issuer } = await connected(
      standardProfile({ accessTokenTypes: ['JWT'], assertionType: 'JWT', assertionHeader: 'x-a' }),
    );
    expect(() => issuer.gate('')).toThrow(IsisError);
    const isis = await connected(PROFILE_ISIS);
    expect(() => isis.issuer.gate('')).toThrow(IsisError);
    expect(() => isis.issuer.gate(ORIGIN)).not.toThrow();
  });

  test('an empty resource audience falls back to the resource uri', async () => {
    const { fake, issuer } = await connected(standardProfile({ accessTokenTypes: ['JWT'] }));
    const token = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type: '',
      claims: { sub: 'u' },
    });
    await expect(
      issuer.resource({ uri: RESOURCE_URI, audience: '' }).verify(bearerRequest(token)),
    ).resolves.toMatchObject({ subject: 'u' });
  });
});

describe('introspection issuer', () => {
  test.each([
    ['isis without iss', PROFILE_ISIS, undefined, false],
    ['isis with the issuer', PROFILE_ISIS, 'issuer', true],
    ['isis with another issuer', PROFILE_ISIS, 'https://evil.example.test', false],
    ['standard without iss', standardProfile({ accessTokenTypes: ['JWT'] }), undefined, true],
    ['standard with a null iss', standardProfile({ accessTokenTypes: ['JWT'] }), null, true],
    ['isis with a null iss', PROFILE_ISIS, null, false],
    ['standard with an empty iss', standardProfile({ accessTokenTypes: ['JWT'] }), '', false],
    [
      'standard with another issuer',
      standardProfile({ accessTokenTypes: ['JWT'] }),
      'https://evil.example.test',
      false,
    ],
  ])('%s', async (_name, profile, iss, accepted) => {
    const { fake, issuer } = await connected(profile);
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    fake.setIntrospection(() => ({
      active: true,
      aud: RESOURCE_URI,
      sub: 'u',
      subject_type: 'user',
      ...(iss === undefined ? {} : { iss: iss === 'issuer' ? fake.url : iss }),
    }));
    const outcome = introspecting(issuer).verify(bearerRequest('opaque'));
    if (accepted) {
      await expect(outcome).resolves.toMatchObject({ subject: 'u' });
    } else {
      await expect(outcome).rejects.toMatchObject({ reason: 'wrong_iss' });
    }
  });
});

describe('compact JWS detection', () => {
  test.each(['a.b.', 'a..c', '.b.c', 'a.b', 'abc', 'a.b.c.d', 'a.b.c=', 'a.b.c d'])(
    '%s is handled as an opaque token',
    async (token) => {
      const { fake, issuer } = await connected(PROFILE_ISIS);
      fake.registerClient({ id: 'api', secret: 'api-secret' });
      const inspected: string[] = [];
      fake.setIntrospection((presented) => {
        inspected.push(presented);
        return { active: true, iss: fake.url, aud: RESOURCE_URI, sub: 'u', subject_type: 'user' };
      });
      await expect(introspecting(issuer).verify(bearerRequest(token))).resolves.toMatchObject({
        subject: 'u',
      });
      expect(inspected).toEqual([token]);
    },
  );
});

describe('token type matching', () => {
  test.each([
    ['JWT', 'application/jwt', true],
    ['JWT', 'Application/JWT', true],
    ['jwt', '', true],
    ['application/jwt', 'JWT', true],
    ['JWT', 'application/at+jwt', false],
    ['application/at+jwt', 'at+jwt', true],
    ['application/at+jwt', 'AT+JWT', true],
    ['AT+JWT', 'application/at+jwt', true],
    ['at+jwt', '', false],
  ])('a profile of %s given a typ of "%s"', async (accessTokenType, type, accepted) => {
    const { fake, issuer } = await connected(
      standardProfile({ accessTokenTypes: [accessTokenType] }),
    );
    const token = await fake.standardAccessToken({
      audience: RESOURCE_URI,
      type,
      claims: { sub: 'u' },
    });
    const outcome = issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token));
    if (accepted) {
      await expect(outcome).resolves.toMatchObject({ subject: 'u' });
    } else {
      await expect(outcome).rejects.toMatchObject({ reason: 'wrong_typ' });
    }
  });

  test('a null typ is an absent typ under the standard profile only', () => {
    const profile = standardProfile({ accessTokenTypes: ['JWT'] });
    expect(profile.typeMatches(['JWT'], null)).toBe(true);
    expect(profile.typeMatches(['JWT'], undefined)).toBe(true);
    expect(standardProfile({ accessTokenTypes: ['at+jwt'] }).typeMatches(['at+jwt'], null)).toBe(
      false,
    );
    expect(PROFILE_ISIS.typeMatches(['at+jwt'], null)).toBe(false);
  });
});

describe('key id rule', () => {
  async function published(count: number) {
    const pairs = await Promise.all(Array.from({ length: count }, () => generateKeyPair('ES256')));
    const keys = await Promise.all(
      pairs.map(async (pair, position) => ({
        ...(await exportJWK(pair.publicKey)),
        kid: `key-${position}`,
        alg: 'ES256',
        use: 'sig',
      })),
    );
    const issuer = createIssuer(
      { issuer: IDP, jwksUri: `${IDP}/jwks`, signingAlgorithms: ['ES256'] },
      {
        profile: standardProfile({ accessTokenTypes: ['JWT'] }),
        fetch: () => Promise.resolve(Response.json({ keys })),
      },
    );
    return { pairs, issuer };
  }

  test.each([
    ['a single key and no kid', 1, undefined, true],
    ['a single key and its kid', 1, 'key-0', true],
    ['a single key and another kid', 1, 'key-z', false],
    ['a single key and an empty kid', 1, '', true],
    ['several keys and no kid', 2, undefined, false],
    ['several keys and an empty kid', 2, '', false],
    ['several keys and the kid', 2, 'key-1', true],
  ])('%s', async (_name, count, kid, accepted) => {
    const { pairs, issuer } = await published(count);
    const now = Math.floor(Date.now() / 1000);
    const token = await new SignJWT({
      sub: 'u',
      iss: IDP,
      aud: RESOURCE_URI,
      iat: now,
      exp: now + 60,
    })
      .setProtectedHeader({ alg: 'ES256', ...(kid === undefined ? {} : { kid }) })
      .sign((pairs[count - 1] as KeyPair).privateKey);
    const outcome = issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token));
    if (accepted) {
      await expect(outcome).resolves.toMatchObject({ subject: 'u' });
    } else {
      await expect(outcome).rejects.toMatchObject({ reason: 'unknown_kid' });
    }
  });
});
