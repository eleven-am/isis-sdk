import { generateKeyPair, SignJWT } from 'jose';
import type { Caller } from '../src/index.js';
import type { FakeIssuer } from '../src/testing/index.js';

export const ORIGIN = 'https://app.example.com';
export const RESOURCE_URI = 'https://api.example.com/v1';
export const WANT_METADATA =
  'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"';

export const WANT_DPOP_ALGS = 'algs="ES256 RS256 EdDSA"';
export const ANONYMOUS_CHALLENGE = `Bearer ${WANT_METADATA}, DPoP ${WANT_DPOP_ALGS}, ${WANT_METADATA}`;

export async function forgedToken(
  issuer: FakeIssuer,
  audience: string,
  type: string,
  kid: string,
): Promise<string> {
  const { privateKey } = await generateKeyPair('RS256', { modulusLength: 2048 });
  return new SignJWT({
    ...issuer.standardClaims(audience, 3600),
    sub: 'attacker',
    subject_type: 'user',
  })
    .setProtectedHeader({ alg: 'RS256', kid, typ: type })
    .sign(privateKey);
}

export function omit(claims: Record<string, unknown>, name: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(claims).filter(([key]) => key !== name));
}

export function userCaller(): Caller {
  return {
    claims: {},
    subject: 'user-1',
    kind: 'user',
    credential: 'session',
    clientId: 'web',
    scopes: ['read', 'write'],
    groups: ['staff'],
    groupsStated: true,
    person: {
      email: 'ada@example.com',
      emailVerified: true,
      name: 'Ada Lovelace',
      givenName: 'Ada',
      familyName: 'Lovelace',
      picture: 'https://issuer.example/pictures/1',
    },
  };
}

export function oauthCaller(): Caller {
  return {
    claims: {},
    subject: 'user-1',
    kind: 'user',
    credential: 'oauth',
    clientId: 'mobile',
    scopes: ['read'],
    groups: ['staff'],
    groupsStated: true,
    actor: 'gateway',
  };
}

export function gateRequest(assertion: string): Request {
  const headers = new Headers();
  if (assertion !== '') {
    headers.set('x-isis-assertion', assertion);
  }
  return new Request(`${ORIGIN}/`, { headers });
}

export function bearerRequest(token: string): Request {
  const headers = new Headers();
  if (token !== '') {
    headers.set('authorization', `Bearer ${token}`);
  }
  return new Request(`${RESOURCE_URI}/things`, { headers });
}

export function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
