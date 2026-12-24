import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  IsisError,
  PROFILE_ISIS,
  standardProfile,
} from '../src/index.js';
import type { Issuer } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { webConfig } from './appworld.js';
import { RESOURCE_URI } from './helpers.js';
import { keycloak, pomerium } from './profileworld.js';

describe('standard profile configuration', () => {
  test.each([
    ['an empty access token type', { accessTokenTypes: [''] }, /accessTokenTypes/],
    ['no access token types', { accessTokenTypes: [] }, /accessTokenTypes/],
    ['alg none', { accessTokenTypes: ['JWT'], algorithms: ['none'] }, /none/],
    ['an HMAC algorithm', { accessTokenTypes: ['JWT'], algorithms: ['HS256'] }, /HS256/],
    ['no algorithms', { accessTokenTypes: ['JWT'], algorithms: [] }, /algorithms/],
    ['an assertion type alone', { accessTokenTypes: ['JWT'], assertionType: 'JWT' }, /together/],
    [
      'an assertion header alone',
      { accessTokenTypes: ['JWT'], assertionHeader: 'x-a' },
      /together/,
    ],
    ['an empty groups path', { accessTokenTypes: ['JWT'], groupsClaim: [] }, /groupsClaim/],
  ])('refuses %s', (_name, config, message) => {
    expect(() => standardProfile(config)).toThrow(message);
    expect(() => standardProfile(config)).toThrow(IsisError);
  });

  test('defaults to the asymmetric algorithms and the groups claim', () => {
    const profile = standardProfile({});
    expect(profile.algorithms).toBeUndefined();
    expect(profile.accessTokenTypes).toEqual(['at+jwt']);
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

export type { Issuer };

describe('issuer metadata', () => {
  test.each([
    ['isis', PROFILE_ISIS],
    ['standard', keycloak()],
  ])('reports the advertised client authentication methods under %s', (_name, profile) => {
    const issuer = createIssuer(
      {
        issuer: 'https://idp.example.com',
        jwksUri: 'https://idp.example.com/jwks',
        tokenEndpointAuthMethods: ['client_secret_post'],
        introspectionEndpointAuthMethods: ['client_secret_post'],
      },
      { profile },
    );
    expect(issuer.metadata.token_endpoint_auth_methods_supported).toEqual(['client_secret_post']);
    expect(issuer.metadata.introspection_endpoint_auth_methods_supported).toEqual([
      'client_secret_post',
    ]);
  });
});
