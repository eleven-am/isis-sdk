import { generateKeyPair } from 'jose';
import { describe, expect, test } from 'vitest';
import type { CryptoKeyPair } from 'oauth4webapi';
import { clientSecret, requireScope } from '../src/index.js';
import type { Requirement, Resource } from '../src/index.js';
import { proofThumbprint, FakeIssuer, signDPoPProof } from '../src/testing/index.js';
import {
  ANONYMOUS_CHALLENGE,
  bearerRequest,
  oauthCaller,
  RESOURCE_URI,
  WANT_DPOP_ALGS,
  WANT_METADATA,
} from './helpers.js';

const TARGET = `${RESOURCE_URI}/things`;
const DPOP_INVALID_TOKEN = `DPoP error="invalid_token", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`;

interface RefusalSetup {
  readonly resource: Resource;
  readonly request: Request;
  readonly requirements?: readonly Requirement[];
}

async function world() {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  return { fake, resource: issuer.resource({ uri: RESOURCE_URI }) };
}

async function boundToken(fake: FakeIssuer, key: CryptoKeyPair): Promise<string> {
  return fake.accessToken({
    resource: RESOURCE_URI,
    caller: oauthCaller(),
    thumbprint: await proofThumbprint(key),
  });
}

async function dpopRequest(token: string, key: CryptoKeyPair, url: string): Promise<Request> {
  const proof = await signDPoPProof({ key, method: 'GET', url, accessToken: token });
  return new Request(TARGET, { headers: { authorization: `DPoP ${token}`, dpop: proof } });
}

const newKey = () => generateKeyPair('ES256', { extractable: true });

const ROWS: Record<
  string,
  { setup: () => Promise<RefusalSetup>; status: number; want: string | null }
> = {
  'no credential': {
    setup: async () => ({ ...(await world()), request: bearerRequest('') }),
    status: 401,
    want: ANONYMOUS_CHALLENGE,
  },
  'invalid token under Bearer': {
    setup: async () => ({ ...(await world()), request: bearerRequest('garbage') }),
    status: 401,
    want: `Bearer error="invalid_token", ${WANT_METADATA}`,
  },
  'invalid token under DPoP': {
    setup: async () => ({
      ...(await world()),
      request: new Request(TARGET, { headers: { authorization: 'DPoP garbage', dpop: 'garbage' } }),
    }),
    status: 401,
    want: DPOP_INVALID_TOKEN,
  },
  'DPoP scheme with an unbound token': {
    setup: async () => {
      const { fake, resource } = await world();
      const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
      return { resource, request: await dpopRequest(token, await newKey(), TARGET) };
    },
    status: 401,
    want: DPOP_INVALID_TOKEN,
  },
  'bound token as Bearer': {
    setup: async () => {
      const { fake, resource } = await world();
      return { resource, request: bearerRequest(await boundToken(fake, await newKey())) };
    },
    status: 401,
    want: DPOP_INVALID_TOKEN,
  },
  'invalid proof': {
    setup: async () => {
      const { fake, resource } = await world();
      const key = await newKey();
      const token = await boundToken(fake, key);
      return { resource, request: await dpopRequest(token, key, `${RESOURCE_URI}/other`) };
    },
    status: 401,
    want: `DPoP error="invalid_dpop_proof", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
  },
  'insufficient scope under Bearer': {
    setup: async () => {
      const { fake, resource } = await world();
      const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
      return { resource, request: bearerRequest(token), requirements: [requireScope('admin')] };
    },
    status: 403,
    want: `Bearer error="insufficient_scope", scope="admin", ${WANT_METADATA}`,
  },
  'insufficient scope under DPoP': {
    setup: async () => {
      const { fake, resource } = await world();
      const key = await newKey();
      const token = await boundToken(fake, key);
      return {
        resource,
        request: await dpopRequest(token, key, TARGET),
        requirements: [requireScope('admin')],
      };
    },
    status: 403,
    want: `DPoP error="insufficient_scope", scope="admin", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
  },
  'binding disagreement': {
    setup: async () => {
      const fake = await FakeIssuer.create();
      fake.registerClient({ id: 'api', secret: 'api-secret' });
      const key = await newKey();
      const thumbprint = await proofThumbprint(key);
      fake.setIntrospection(() => ({
        active: true,
        iss: fake.url,
        aud: [RESOURCE_URI],
        sub: 'user-1',
        client_id: 'mobile',
        scope: 'read',
        subject_type: 'user',
        token_type: 'DPoP',
        cnf: { jkt: thumbprint },
      }));
      const issuer = await fake.connect();
      const resource = issuer.resource({
        uri: RESOURCE_URI,
        introspection: { clientId: 'api', auth: clientSecret('api-secret') },
      });
      const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
      return { resource, request: bearerRequest(token) };
    },
    status: 401,
    want: DPOP_INVALID_TOKEN,
  },
  'keys unavailable': {
    setup: async () => {
      const { fake, resource } = await world();
      const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
      fake.close();
      return { resource, request: bearerRequest(token) };
    },
    status: 503,
    want: null,
  },
};

describe('every refusal carries the same status and challenge lines', () => {
  for (const [name, row] of Object.entries(ROWS)) {
    test(name, async () => {
      const setup = await row.setup();
      let called = false;
      const response = await setup.resource.protect(
        () => {
          called = true;
          return new Response(null, { status: 204 });
        },
        ...(setup.requirements ?? []),
      )(setup.request);
      expect(response.status).toBe(row.status);
      expect(response.headers.get('www-authenticate')).toBe(row.want);
      expect(called).toBe(false);
    });
  }
});
