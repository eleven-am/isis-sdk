import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  discover,
  InvalidTokenError,
  IssuerMismatchError,
  privateKey,
  PROFILE_ISIS,
  standardProfile,
} from '../src/index.js';
import type { Profile } from '../src/index.js';
import { STATE_KEY } from './appworld.js';

const DIRECTORY = join(import.meta.dirname, '..', '..', 'spec', 'profiles', 'v1');
const HOST = 'https://idp.example.test';
const RESOURCE_URI = 'https://api.example.test';

interface ClientAuthCase {
  readonly name: string;
  readonly claimSet: 'isis' | 'standard';
  readonly tokenEndpointAuthMethods?: string[];
  readonly introspectionEndpointAuthMethods?: string[];
  readonly endpoint: 'token' | 'introspection';
  readonly expected: string;
  readonly clientAssertionAudience?: 'issuer' | 'endpoint';
  readonly expectedAudience?: string;
}

interface DiscoveryCase {
  readonly name: string;
  readonly claimSet: 'isis' | 'standard';
  readonly issuer: string;
  readonly openidStatus: number;
  readonly oauthStatus: number;
  readonly documentIssuer: string;
  readonly requests: string[];
  readonly outcome: string;
  readonly signIn: boolean;
}

function read(name: string): unknown {
  return JSON.parse(readFileSync(join(DIRECTORY, name), 'utf8'));
}

function profileOf(
  claimSet: 'isis' | 'standard',
  clientAssertionAudience?: 'issuer' | 'endpoint',
): Profile {
  if (claimSet === 'isis') {
    return PROFILE_ISIS;
  }
  return standardProfile(clientAssertionAudience === undefined ? {} : { clientAssertionAudience });
}

async function authenticationSent(entry: ClientAuthCase) {
  let sent: { authorization: string | null; form: URLSearchParams } | undefined;
  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    sent = {
      authorization: request.headers.get('authorization'),
      form: new URLSearchParams(await request.text()),
    };
    return Response.json({ access_token: 'a', token_type: 'Bearer', active: false });
  };
  const issuer = createIssuer(
    {
      issuer: HOST,
      jwksUri: `${HOST}/jwks`,
      tokenEndpoint: `${HOST}/token`,
      introspectionEndpoint: `${HOST}/introspect`,
      ...(entry.tokenEndpointAuthMethods === undefined
        ? {}
        : { tokenEndpointAuthMethods: entry.tokenEndpointAuthMethods }),
      ...(entry.introspectionEndpointAuthMethods === undefined
        ? {}
        : { introspectionEndpointAuthMethods: entry.introspectionEndpointAuthMethods }),
    },
    { profile: profileOf(entry.claimSet, entry.clientAssertionAudience), fetch },
  );
  const auth = entry.expected === 'private_key_jwt' ? await signingKey() : clientSecret('s3cret');
  if (entry.endpoint === 'token') {
    await issuer.service({ clientId: 'svc', auth }).tokenSource(RESOURCE_URI).token();
  } else {
    const resource = issuer.resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'svc', auth },
    });
    await expect(
      resource.verify(new Request(RESOURCE_URI, { headers: { authorization: 'Bearer opaque' } })),
    ).rejects.toBeInstanceOf(InvalidTokenError);
  }
  return sent;
}

async function signingKey() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ]);
  return privateKey(pair.privateKey, 'k1');
}

function methodOf(sent: { authorization: string | null; form: URLSearchParams } | undefined) {
  if (sent?.form.has('client_assertion') === true) {
    return 'private_key_jwt';
  }
  return sent?.authorization?.startsWith('Basic ') === true
    ? 'client_secret_basic'
    : 'client_secret_post';
}

describe('the client authentication method vectors', () => {
  for (const entry of read('client-auth.json') as ClientAuthCase[]) {
    test(entry.name, async () => {
      const sent = await authenticationSent(entry);
      const method = methodOf(sent);
      expect(method).toBe(entry.expected);
      if (method === 'private_key_jwt') {
        expect(decodeJwt(sent?.form.get('client_assertion') ?? '').aud).toBe(
          entry.expectedAudience,
        );
        return;
      }
      expect(sent?.form.get('client_secret') ?? undefined).toBe(
        method === 'client_secret_post' ? 's3cret' : undefined,
      );
      expect(sent?.form.get('client_id')).toBe(method === 'client_secret_post' ? 'svc' : null);
    });
  }
});

describe('the discovery vectors', () => {
  for (const entry of read('discovery.json') as DiscoveryCase[]) {
    test(entry.name, async () => {
      const requested: string[] = [];
      const fetch = (input: string | URL | Request): Promise<Response> => {
        const url = String(input instanceof Request ? input.url : input);
        requested.push(url);
        const status = url.includes('oauth-authorization-server')
          ? entry.oauthStatus
          : entry.openidStatus;
        return Promise.resolve(
          Response.json(
            {
              issuer: entry.documentIssuer,
              jwks_uri: `${HOST}/jwks`,
              token_endpoint: `${HOST}/token`,
              authorization_endpoint: `${HOST}/authorize`,
            },
            { status },
          ),
        );
      };
      const discovered = await discover(entry.issuer, {
        profile: profileOf(entry.claimSet),
        fetch,
      }).then(
        (issuer) => ({ outcome: 'discovered', issuer }),
        (failure: unknown) => ({
          outcome: failure instanceof IssuerMismatchError ? 'issuer_mismatch' : 'failed',
          issuer: undefined,
        }),
      );
      expect(discovered.outcome).toBe(entry.outcome);
      expect(requested).toEqual(entry.requests);
      const { issuer } = discovered;
      if (issuer === undefined) {
        return;
      }
      const signIn = () =>
        issuer.app({
          clientId: 'web',
          auth: clientSecret('s3cret'),
          redirectUrl: 'https://app.example.test/callback',
          stateKey: STATE_KEY,
        });
      if (entry.signIn) {
        expect(signIn).not.toThrow();
      } else {
        expect(signIn).toThrow(/OpenID Connect/);
      }
    });
  }
});

describe('a standard issuer advertising no accepted algorithm', () => {
  const metadata = {
    issuer: HOST,
    jwksUri: `${HOST}/jwks`,
    signingAlgorithms: ['HS256', 'none'],
  };

  test('is refused, while the isis profile ignores what is advertised', () => {
    expect(() => createIssuer(metadata, { profile: standardProfile({}) })).toThrow(/algorithm/);
    expect(createIssuer(metadata).algorithms).toEqual(['RS256']);
  });
});
