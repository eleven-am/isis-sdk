import { decodeJwt } from 'jose';
import { describe, expect, test } from 'vitest';
import { InvalidTokenError, clientSecret, discover } from '../src/index.js';
import type { LogoutNotice } from '../src/index.js';
import type { Caller, Credential, Issuer } from '../src/index.js';
import {
  decodeVectors,
  readAnonymousVectors,
  readKeySet,
  readVectors,
  VECTOR_ISSUER,
} from './vectors.js';
import type { Vector, VectorCaller } from './vectors.js';

function staticIssuer(): (input: string | URL) => Promise<Response> {
  const keys = readKeySet();
  return (input) => {
    const path = new URL(input).pathname;
    if (path === '/.well-known/openid-configuration') {
      return Promise.resolve(
        Response.json({
          issuer: VECTOR_ISSUER,
          jwks_uri: `${VECTOR_ISSUER}/jwks.json`,
          token_endpoint: `${VECTOR_ISSUER}/oauth2/token`,
          authorization_endpoint: `${VECTOR_ISSUER}/oauth2/authorize`,
        }),
      );
    }
    if (path === '/jwks.json') {
      return Promise.resolve(
        new Response(keys, { headers: { 'content-type': 'application/json' } }),
      );
    }
    return Promise.resolve(new Response('not found', { status: 404 }));
  };
}

function issuerAt(at: string): Promise<Issuer> {
  return discover(VECTOR_ISSUER, { fetch: staticIssuer(), now: () => new Date(at) });
}

function text(claims: Record<string, unknown>, name: string): string | undefined {
  const value = claims[name];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function expectedCaller(
  claims: Record<string, unknown>,
  fallback: Credential,
  token: string,
): Caller {
  const kind = text(claims, 'subject_type') as Caller['kind'];
  const credential = (text(claims, 'credential') ?? fallback) as Credential;
  const scope = text(claims, 'scope') ?? '';
  const expiry = claims.exp;
  const authTime = claims.auth_time;
  const credentialExpiry = claims.credential_exp;
  const actor = claims.act as Record<string, unknown> | undefined;
  const base = {
    claims: decodeJwt(token),
    subject: text(claims, 'sub') as string,
    kind,
    credential,
    scopes: scope.split(/\s+/).filter(Boolean),
    groups: (claims.groups as string[] | undefined) ?? [],
    groupsStated: claims.groups !== undefined,
    ...defined({
      clientId: text(claims, 'client_id'),
      tokenId: text(claims, 'jti'),
      actor: actor === undefined ? undefined : text(actor, 'sub'),
      expiresAt: typeof expiry === 'number' ? new Date(expiry * 1000) : undefined,
      credentialExpires:
        typeof credentialExpiry === 'number' ? new Date(credentialExpiry * 1000) : undefined,
      authTime: typeof authTime === 'number' ? new Date(authTime * 1000) : undefined,
      acr: text(claims, 'acr'),
    }),
  };
  if (kind === 'service') {
    return {
      ...base,
      service: defined({
        name: text(claims, 'service_name'),
        slug: text(claims, 'service_slug'),
        ownerId: text(claims, 'owner_id'),
      }),
    };
  }
  const person = {
    emailVerified: claims.email_verified === true,
    ...defined({
      email: text(claims, 'email'),
      name: text(claims, 'name'),
      givenName: text(claims, 'given_name'),
      familyName: text(claims, 'family_name'),
      picture: text(claims, 'picture'),
    }),
  };
  const hasPerson = person.emailVerified || Object.keys(person).length > 1;
  return hasPerson ? { ...base, person } : base;
}

function defined<T extends Record<string, unknown>>(fields: T): Partial<T> {
  return Object.fromEntries(
    Object.entries(fields).filter(([, value]) => value !== undefined),
  ) as Partial<T>;
}

/** The path the assertion vectors' `htu` claim is bound to. */
const VECTOR_REQUEST_PATH = '/library';

async function gateAt(entry: Vector) {
  const issuer = await issuerAt(entry.verify.at);
  return issuer.gate(entry.verify.aud).verify({
    headers: { 'x-isis-assertion': entry.token },
    method: 'GET',
    url: `${entry.verify.aud}${VECTOR_REQUEST_PATH}`,
  });
}

describe('conformance', () => {
  test('empty vector files are refused', () => {
    expect(() => decodeVectors('[]')).toThrow(/no entries/);
  });

  describe('assertions decode to the declared callers', () => {
    const callers = new Map(
      readVectors<VectorCaller>('callers.json').map((entry) => [entry.name, entry]),
    );
    for (const entry of readVectors<Vector>('assertion_positive.json')) {
      test(entry.name, async () => {
        const declared = callers.get(entry.name);
        expect(declared?.audience).toBe(entry.verify.aud);
        const want = {
          ...expectedCaller((declared as VectorCaller).claims, 'session', entry.token),
          ...defined({ tokenId: text(entry.expected_claims ?? {}, 'jti') }),
          expiresAt: new Date(((entry.expected_claims ?? {}).exp as number) * 1000),
        };
        expect(await gateAt(entry)).toEqual(want);
      });
    }
  });

  describe('negative vectors fail with their named reason', () => {
    for (const entry of readVectors<Vector>('negative.json')) {
      test(entry.name, async () => {
        await expect(gateAt(entry)).rejects.toMatchObject({ reason: entry.failure });
      });
    }
  });

  describe('access tokens decode to the expected callers', () => {
    for (const entry of readVectors<Vector>('access_token_positive.json')) {
      test(entry.name, async () => {
        const issuer = await issuerAt(entry.verify.at);
        const resource = issuer.resource({ uri: entry.verify.aud });
        const claims = entry.expected_claims ?? {};
        const request = new Request(`${entry.verify.aud}/things`, {
          headers: { authorization: `Bearer ${entry.token}` },
        });
        if ('cnf' in claims) {
          await expect(resource.verify(request)).rejects.toMatchObject({
            reason: 'sender_constrained',
          });
          return;
        }
        expect(await resource.verify(request)).toEqual(
          expectedCaller(claims, 'oauth', entry.token),
        );
      });
    }
  });

  describe('logout tokens decode to the expected notices', () => {
    for (const entry of readVectors<Vector>('logout_token_positive.json')) {
      test(entry.name, async () => {
        const issuer = await issuerAt(entry.verify.at);
        const app = issuer.app({
          clientId: entry.verify.aud,
          auth: clientSecret('secret'),
          redirectUrl: 'https://app.example.test/callback',
          stateKey: Uint8Array.from({ length: 32 }, (_, index) => index + 1),
        });
        const notices: LogoutNotice[] = [];
        const response = await app.backChannelLogout((notice) => {
          notices.push(notice);
        })(
          new Request('https://app.example.test/backchannel', {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ logout_token: entry.token }),
          }),
        );
        const claims = entry.expected_claims ?? {};
        expect(response.status).toBe(200);
        expect(notices).toEqual([
          defined({
            subject: text(claims, 'sub'),
            sessionId: text(claims, 'sid'),
            tokenId: text(claims, 'jti'),
          }),
        ]);
      });
    }
  });

  describe('the optional gate follows the anonymous vectors', () => {
    const anonymous = readAnonymousVectors();
    for (const entry of anonymous.optional_cases) {
      test(entry.name, async () => {
        const badSignature = readVectors<Vector>('negative.json').find(
          (vector) => vector.name === 'bad_signature',
        ) as Vector;
        const gate = (await issuerAt(badSignature.verify.at)).gate(badSignature.verify.aud);
        const outcome = gate.verifyOptional({
          headers: entry.headers,
          method: entry.method,
          url: entry.url,
        });
        if (entry.expect === 'anonymous') {
          expect(await outcome).toBeUndefined();
        } else {
          await expect(outcome).rejects.toBeInstanceOf(InvalidTokenError);
        }
      });
    }

    test('every identity header without an assertion is refused', async () => {
      const gate = (await issuerAt('2026-12-20T12:00:10Z')).gate(
        'https://immich.example.test:8443',
      );
      const names = anonymous.identity_header_names.filter((name) => name !== 'x-isis-assertion');
      expect(names.length).toBeGreaterThan(0);
      for (const name of names) {
        await expect(
          gate.verifyOptional({
            headers: { [name]: 'value' },
            method: 'GET',
            url: 'https://immich.example.test:8443/library',
          }),
        ).rejects.toMatchObject({ reason: 'malformed' });
      }
    });
  });
});
