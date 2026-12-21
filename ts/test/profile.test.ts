import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  EndSessionUnavailableError,
  InvalidTokenError,
  IsisError,
  PROFILE_ISIS,
  standardProfile,
} from '../src/index.js';
import type { Issuer, Profile, StandardProfileConfig } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import type { FakeIssuerOptions } from '../src/testing/index.js';
import { ada, callbackFor, newAppWorld, startSignIn, webConfig } from './appworld.js';
import { bearerRequest, gateRequest, ORIGIN, RESOURCE_URI } from './helpers.js';

const POMERIUM_HEADER = 'x-pomerium-jwt-assertion';

function pomerium(): Profile {
  return standardProfile({
    algorithms: ['ES256'],
    accessTokenType: 'JWT',
    assertionType: 'JWT',
    assertionHeader: POMERIUM_HEADER,
  });
}

function keycloak(overrides: Partial<StandardProfileConfig> = {}): Profile {
  return standardProfile({
    accessTokenType: 'JWT',
    groupsClaim: ['realm_access', 'roles'],
    ...overrides,
  });
}

async function connected(profile: Profile, options: FakeIssuerOptions = {}) {
  const fake = await FakeIssuer.create(options);
  const issuer = await fake.connect({ profile });
  return { fake, issuer };
}

function expectReason(failure: Promise<unknown>, reason: string): Promise<void> {
  return expect(failure).rejects.toMatchObject({ reason });
}

describe('standard profile configuration', () => {
  test.each([
    ['an empty access token type', { accessTokenType: '' }, /accessTokenType/],
    ['alg none', { accessTokenType: 'JWT', algorithms: ['none'] }, /none/],
    ['an HMAC algorithm', { accessTokenType: 'JWT', algorithms: ['HS256'] }, /HS256/],
    ['no algorithms', { accessTokenType: 'JWT', algorithms: [] }, /algorithms/],
    ['an assertion type alone', { accessTokenType: 'JWT', assertionType: 'JWT' }, /together/],
    ['an assertion header alone', { accessTokenType: 'JWT', assertionHeader: 'x-a' }, /together/],
    ['an empty groups path', { accessTokenType: 'JWT', groupsClaim: [] }, /groupsClaim/],
  ])('refuses %s', (_name, config, message) => {
    expect(() => standardProfile(config)).toThrow(message);
    expect(() => standardProfile(config)).toThrow(IsisError);
  });

  test('defaults to the asymmetric algorithms and the groups claim', () => {
    const profile = standardProfile({ accessTokenType: 'at+jwt' });
    expect(profile.algorithms).toEqual(['RS256', 'ES256', 'EdDSA']);
    expect(profile.groupsPath).toEqual(['groups']);
    expect(profile.assertion).toBeUndefined();
  });
});

describe('issuer endpoints', () => {
  test('builds from an issuer and a jwks_uri alone, while app and service refuse the gap', () => {
    const issuer = createIssuer({
      issuer: 'https://idp.example.com',
      jwksUri: 'https://idp.example.com/jwks',
    });
    expect(issuer.resource({ uri: RESOURCE_URI })).toBeDefined();
    expect(() => issuer.service({ clientId: 'svc', auth: clientSecret('s') })).toThrow(
      /token_endpoint/,
    );
    expect(() => issuer.app(webConfig())).toThrow(IsisError);
  });

  test('an app on an issuer without a token endpoint is refused at construction', async () => {
    const fake = await FakeIssuer.create({ withoutTokenEndpoint: true });
    const issuer = await fake.connect();
    expect(() => issuer.app(webConfig())).toThrow(/token_endpoint/);
  });

  test('a bare host is an issuer identifier under the standard profile only', () => {
    const metadata = { issuer: 'authenticate.example.com', jwksUri: 'https://a.example.com/jwks' };
    expect(createIssuer(metadata, { profile: pomerium() }).url).toBe('authenticate.example.com');
    expect(() => createIssuer(metadata, { profile: PROFILE_ISIS })).toThrow(/https/);
  });

  test('https is enforced on the key set and every endpoint under the standard profile', () => {
    const profile = pomerium();
    const base = { issuer: 'authenticate.example.com', jwksUri: 'https://a.example.com/jwks' };
    expect(() =>
      createIssuer({ ...base, jwksUri: 'http://a.example.com/jwks' }, { profile }),
    ).toThrow(/jwksUri/);
    expect(() =>
      createIssuer({ ...base, tokenEndpoint: 'http://a.example.com/token' }, { profile }),
    ).toThrow(/tokenEndpoint/);
  });
});

describe('gate under the standard profile', () => {
  test('reads its configured header and verifies an ES256 assertion', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const gate = issuer.gate('app.example.com');
    const assertion = await fake.standardAssertion({
      audience: 'app.example.com',
      type: '',
      claims: { sub: 'user-9', email: 'ada@example.com', email_verified: true, groups: ['ops'] },
    });
    const caller = await gate.verify(new Headers({ [POMERIUM_HEADER]: assertion }));
    expect(caller).toMatchObject({
      subject: 'user-9',
      kind: 'user',
      credential: 'session',
      groups: ['ops'],
      person: { email: 'ada@example.com', emailVerified: true },
    });
    await expect(gate.verify(gateRequest(assertion))).rejects.toMatchObject({
      name: 'NoCredentialError',
    });
  });

  test('compares the audience literally', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const gate = issuer.gate('app.example.com');
    const assertion = await fake.standardAssertion({
      audience: 'App.Example.com',
      claims: { sub: 'u' },
    });
    await expectReason(gate.verify(new Headers({ [POMERIUM_HEADER]: assertion })), 'wrong_aud');
  });

  test('accepts any audience in a list', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const assertion = await fake.standardAssertion({
      audience: ['other-tag', 'app-tag'],
      claims: { sub: 'u' },
    });
    await expect(
      issuer.gate('app-tag').verify(new Headers({ [POMERIUM_HEADER]: assertion })),
    ).resolves.toMatchObject({ subject: 'u' });
  });

  test('an issuer whose profile has no assertion settings builds no gate', async () => {
    const { issuer } = await connected(keycloak());
    expect(() => issuer.gate(ORIGIN)).toThrow(IsisError);
  });

  test('an explicit foreign type is refused where the profile expects the generic one', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const assertion = await fake.standardAssertion({
      audience: 'app.example.com',
      type: 'at+jwt',
      claims: { sub: 'u' },
    });
    await expectReason(
      issuer.gate('app.example.com').verify(new Headers({ [POMERIUM_HEADER]: assertion })),
      'wrong_typ',
    );
  });
});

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
    const typed = await connected(standardProfile({ accessTokenType: 'at+jwt' }));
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

  test('refuses an ID token presented as an access token', async () => {
    const { fake, issuer } = await connected(keycloak());
    const resource = issuer.resource({ uri: RESOURCE_URI });
    const asSeparateAudience = await fake.standardIDToken({
      audience: 'web',
      claims: { sub: 'u', nonce: 'n-1' },
    });
    await expectReason(resource.verify(bearerRequest(asSeparateAudience)), 'wrong_aud');
    const sameAudience = await fake.standardIDToken({
      audience: RESOURCE_URI,
      claims: { sub: 'u', nonce: 'n-1' },
    });
    await expectReason(resource.verify(bearerRequest(sameAudience)), 'malformed');
  });

  test('refuses a logout token presented as an access token', async () => {
    const { fake, issuer } = await connected(standardProfile({ accessTokenType: 'at+jwt' }));
    const token = await fake.logoutToken({ clientId: RESOURCE_URI, subject: 'u' });
    await expectReason(
      issuer.resource({ uri: RESOURCE_URI }).verify(bearerRequest(token)),
      'wrong_typ',
    );
  });

  test('accepts a media type in its application/ form', async () => {
    const { fake, issuer } = await connected(standardProfile({ accessTokenType: 'at+jwt' }));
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
    for (const claims of [{ realm_access: 'admin' }, { realm_access: { roles: 'admin' } }]) {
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

describe('app under the profiles', () => {
  async function standardWorld(options: FakeIssuerOptions = {}) {
    return newAppWorld(options, { profile: standardProfile({ accessTokenType: 'JWT' }) });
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
        { profile: standardProfile({ accessTokenType: 'JWT', algorithms: [algorithm] }) },
      );
      expect((await signIn(world)).caller.subject).toBe('user-1');
    },
  );

  test('an ID token signed outside the profile algorithms is refused', async () => {
    const world = await newAppWorld(
      { signingAlgorithm: 'ES256' },
      { profile: standardProfile({ accessTokenType: 'JWT', algorithms: ['RS256'] }) },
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

export type { Issuer };
