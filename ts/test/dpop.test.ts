import { base64url, decodeJwt, generateKeyPair } from 'jose';
import { describe, expect, test } from 'vitest';
import { DPoPVerifier } from '../src/dpop.js';
import { parseStrictObject } from '../src/proofjson.js';
import { clockedReplayStore, ReplayCache } from '../src/replay.js';
import type { ReplayStore } from '../src/replay.js';
import { clientSecret, DPoPProofError, InvalidTokenError, requireScope } from '../src/index.js';
import type { Caller, DiscoverOptions } from '../src/index.js';
import { ManualClock } from './appworld.js';
import { proofThumbprint, FakeIssuer, signDPoPProof } from '../src/testing/index.js';
import type { DPoPAlgorithm } from '../src/testing/index.js';
import { oauthCaller, RESOURCE_URI, WANT_DPOP_ALGS, WANT_METADATA } from './helpers.js';

const THINGS = `${RESOURCE_URI}/things`;

async function boundSetup(caller: Caller = oauthCaller()) {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  const key = await generateKeyPair('ES256', { extractable: true });
  const token = await fake.accessToken({
    resource: RESOURCE_URI,
    caller,
    thumbprint: await proofThumbprint(key),
  });
  return { fake, issuer, key, token, resource: issuer.resource({ uri: RESOURCE_URI }) };
}

function dpopRequest(token: string, proof: string | string[], url = THINGS, method = 'GET') {
  const headers = new Headers({ authorization: `DPoP ${token}` });
  for (const value of Array.isArray(proof) ? proof : [proof]) {
    headers.append('dpop', value);
  }
  return new Request(url, { method, headers });
}

describe('resource DPoP', () => {
  test('accepts a proof whose iat has a fraction', async () => {
    const { key, token, resource } = await boundSetup();
    const proof = await signDPoPProof({
      key,
      method: 'GET',
      url: THINGS,
      accessToken: token,
      claims: { iat: Date.now() / 1000 },
    });
    await expect(resource.verify(dpopRequest(token, proof))).resolves.toMatchObject({
      subject: 'user-1',
    });
  });

  test('accepts every proof algorithm and ignores the query', async () => {
    const algorithms: DPoPAlgorithm[] = ['ES256', 'RS256', 'EdDSA'];
    for (const algorithm of algorithms) {
      const fake = await FakeIssuer.create();
      const resource = (await fake.connect()).resource({ uri: RESOURCE_URI });
      const key = await generateKeyPair(algorithm, { extractable: true });
      const token = await fake.accessToken({
        resource: RESOURCE_URI,
        caller: oauthCaller(),
        thumbprint: await proofThumbprint(key),
      });
      const proof = await signDPoPProof({
        key,
        algorithm,
        method: 'POST',
        url: THINGS,
        accessToken: token,
      });
      const request = dpopRequest(token, proof, `${THINGS}?page=2#top`, 'POST');
      await expect(resource.verify(request), algorithm).resolves.toMatchObject({
        subject: 'user-1',
      });
    }
  });

  test('refuses a bound token presented as Bearer with a DPoP challenge', async () => {
    const { token, resource } = await boundSetup();
    const request = new Request(THINGS, { headers: { authorization: `Bearer ${token}` } });
    await expect(resource.verify(request)).rejects.toMatchObject({ reason: 'sender_constrained' });
    const response = await resource.protect(() => new Response(null))(request);
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe(
      `DPoP error="invalid_token", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
    );
  });

  test('refuses an unbound token presented under the DPoP scheme', async () => {
    const { fake, resource } = await boundSetup();
    const unbound = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const response = await resource.protect(() => new Response(null))(
      new Request(THINGS, { headers: { authorization: `DPoP ${unbound}` } }),
    );
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe(
      `DPoP error="invalid_token", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
    );
  });

  test('a garbage token under the DPoP scheme gets a DPoP invalid_token challenge', async () => {
    const { resource } = await boundSetup();
    const response = await resource.protect(() => new Response(null))(
      new Request(THINGS, { headers: { authorization: 'DPoP garbage' } }),
    );
    expect(response.headers.get('www-authenticate')).toBe(
      `DPoP error="invalid_token", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
    );
  });

  test('proof failures are invalid_dpop_proof challenges', async () => {
    const { key, token, resource } = await boundSetup();
    const stranger = await generateKeyPair('ES256', { extractable: true });
    const now = Math.floor(Date.now() / 1000);
    const base = { key, method: 'GET', url: THINGS, accessToken: token };
    const proofs: Record<string, Promise<string | undefined>> = {
      missing: Promise.resolve(undefined),
      'wrong method': signDPoPProof({ ...base, method: 'DELETE' }),
      'wrong url': signDPoPProof({ ...base, url: `${RESOURCE_URI}/other` }),
      'stale iat': signDPoPProof({ ...base, claims: { iat: now - 3600 } }),
      'future iat': signDPoPProof({ ...base, claims: { iat: now + 3600 } }),
      'wrong ath': signDPoPProof({ ...base, claims: { ath: 'AAAA' } }),
      'missing ath': signDPoPProof({ ...base, claims: { ath: undefined } }),
      'missing jti': signDPoPProof({ ...base, claims: { jti: undefined } }),
      'other key': signDPoPProof({ ...base, key: stranger }),
    };
    for (const [name, pending] of Object.entries(proofs)) {
      const proof = await pending;
      const request = dpopRequest(token, proof ?? []);
      await expect(resource.verify(request), name).rejects.toBeInstanceOf(DPoPProofError);
      const response = await resource.protect(() => new Response(null))(request);
      expect(response.status, name).toBe(401);
      expect(response.headers.get('www-authenticate'), name).toBe(
        `DPoP error="invalid_dpop_proof", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
      );
    }
  });

  test('a DPoP proof error is an invalid token error', async () => {
    const { token, resource } = await boundSetup();
    const failure = await resource.verify(dpopRequest(token, [])).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(InvalidTokenError);
  });

  test('refuses a replayed proof', async () => {
    const { key, token, resource } = await boundSetup();
    const proof = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    await expect(resource.verify(dpopRequest(token, proof))).resolves.toBeDefined();
    await expect(resource.verify(dpopRequest(token, proof))).rejects.toMatchObject({
      reason: 'dpop_proof',
    });
  });

  test('refuses two DPoP headers', async () => {
    const { key, token, resource } = await boundSetup();
    const first = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    const second = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    await expect(resource.verify(dpopRequest(token, [first, second]))).rejects.toBeInstanceOf(
      DPoPProofError,
    );
  });

  test('refuses an unsigned proof', async () => {
    const { key, token, resource } = await boundSetup();
    const proof = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    const [header, payload] = proof.split('.') as [string, string];
    await expect(
      resource.verify(dpopRequest(token, `${header}.${payload}.`)),
    ).rejects.toBeInstanceOf(DPoPProofError);
  });

  test('the public URL is the resource origin plus the request path, never the Host header', async () => {
    const { key, token, resource } = await boundSetup();
    const proof = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    const behindProxy = dpopRequest(token, proof, 'http://10.0.0.7:8080/v1/things?trace=1');
    await expect(resource.verify(behindProxy)).resolves.toBeDefined();
  });

  test('a public URL override decides the proof target', async () => {
    const { fake, key, token } = await boundSetup();
    const resource = (await fake.connect()).resource({
      uri: RESOURCE_URI,
      publicUrl: (request) => `https://edge.example.com${new URL(request.url).pathname}`,
    });
    const proof = await signDPoPProof({
      key,
      method: 'GET',
      url: 'https://edge.example.com/v1/things',
      accessToken: token,
    });
    await expect(
      resource.verify(dpopRequest(token, proof, 'http://10.0.0.7:8080/v1/things')),
    ).resolves.toBeDefined();
  });

  test('a missing scope under DPoP is a DPoP insufficient_scope challenge', async () => {
    const { key, token, resource } = await boundSetup();
    const proof = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    const response = await resource.protect(
      () => new Response(null),
      requireScope('admin'),
    )(dpopRequest(token, proof));
    expect(response.status).toBe(403);
    expect(response.headers.get('www-authenticate')).toBe(
      `DPoP error="insufficient_scope", scope="admin", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
    );
  });

  test('exposes auth_time and acr to the caller', async () => {
    const authTime = new Date('2026-12-01T10:00:00Z');
    const { fake, resource } = await boundSetup();
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: { ...oauthCaller(), authTime, acr: 'phr' },
    });
    const request = new Request(THINGS, { headers: { authorization: `Bearer ${token}` } });
    await expect(resource.verify(request)).resolves.toMatchObject({ authTime, acr: 'phr' });
  });
});

describe('resource DPoP with introspection', () => {
  async function introspecting(
    respond: (fake: FakeIssuer, jkt: string) => Record<string, unknown>,
  ) {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    const key = await generateKeyPair('ES256', { extractable: true });
    const jkt = await proofThumbprint(key);
    fake.setIntrospection(() => respond(fake, jkt));
    const resource = (await fake.connect()).resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: oauthCaller(),
      thumbprint: jkt,
    });
    const proof = await signDPoPProof({ key, method: 'GET', url: THINGS, accessToken: token });
    return { resource, request: dpopRequest(token, proof) };
  }

  function active(fake: FakeIssuer, extra: Record<string, unknown>): Record<string, unknown> {
    return {
      active: true,
      iss: fake.url,
      aud: [RESOURCE_URI],
      sub: 'user-1',
      subject_type: 'user',
      client_id: 'mobile',
      scope: 'read',
      auth_time: 1_797_767_700,
      acr: 'phr',
      ...extra,
    };
  }

  test('admits a bound token the introspection confirms', async () => {
    const { resource, request } = await introspecting((fake, jkt) =>
      active(fake, { token_type: 'DPoP', cnf: { jkt } }),
    );
    await expect(resource.verify(request)).resolves.toMatchObject({
      subject: 'user-1',
      authTime: new Date(1_797_767_700_000),
      acr: 'phr',
    });
  });

  test('refuses when introspection reports no binding', async () => {
    const { resource, request } = await introspecting((fake) => active(fake, {}));
    await expect(resource.verify(request)).rejects.toMatchObject({ reason: 'sender_constrained' });
  });

  test('refuses when introspection reports another key', async () => {
    const { resource, request } = await introspecting((fake) =>
      active(fake, { token_type: 'DPoP', cnf: { jkt: 'another' } }),
    );
    await expect(resource.verify(request)).rejects.toMatchObject({ reason: 'sender_constrained' });
  });

  test('refuses a binding whose token_type is not DPoP', async () => {
    const { resource, request } = await introspecting((fake, jkt) =>
      active(fake, { token_type: 'Bearer', cnf: { jkt } }),
    );
    await expect(resource.verify(request)).rejects.toMatchObject({ reason: 'malformed' });
  });
});

describe('pathological proofs', () => {
  const encode = (text: string) => base64url.encode(new TextEncoder().encode(text));
  const nested = (depth: number) => `${'['.repeat(depth)}${']'.repeat(depth)}`;
  const presentationOf = (proof: string) => ({
    proof,
    method: 'GET',
    url: THINGS,
    accessToken: 'token',
    thumbprint: 'jkt',
  });
  const verify = (proof: string) =>
    new DPoPVerifier(() => new Date()).verify(presentationOf(proof)).then(
      () => undefined,
      (error: unknown) => error,
    );

  test('an oversized proof is malformed', async () => {
    const proof = `${encode(`{"deep":${nested(200_000)}}`)}.${encode('{}')}.AAAA`;
    const failure = await verify(proof);
    expect(failure).toBeInstanceOf(DPoPProofError);
    expect((failure as DPoPProofError).proofReason).toBe('malformed');
  });

  test('a header nested past the depth cap is malformed without an exception', async () => {
    const proof = `${encode(`{"deep":${nested(3000)}}`)}.${encode('{}')}.AAAA`;
    const failure = await verify(proof);
    expect(failure).toBeInstanceOf(DPoPProofError);
    expect((failure as DPoPProofError).proofReason).toBe('malformed');
  });

  test('the strict parser refuses any nesting past 16 levels and never throws', () => {
    const bytes = (text: string) => new TextEncoder().encode(text);
    expect(parseStrictObject(bytes(`{"a":${nested(1_000_000)}}`))).toBeUndefined();
    expect(parseStrictObject(bytes(`{"a":${nested(15)}}`))).toBeDefined();
    expect(parseStrictObject(bytes(`{"a":${nested(16)}}`))).toBeUndefined();
  });
});

describe('replay stores', () => {
  async function replaySetup(options: DiscoverOptions) {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect(options);
    const key = await generateKeyPair('ES256', { extractable: true });
    const jkt = await proofThumbprint(key);
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: oauthCaller(),
      thumbprint: jkt,
    });
    const resource = issuer.resource({ uri: RESOURCE_URI });
    const signed = (issuedAt?: Date) =>
      signDPoPProof({
        key,
        method: 'GET',
        url: THINGS,
        accessToken: token,
        ...(issuedAt === undefined
          ? {}
          : { claims: { iat: Math.floor(issuedAt.getTime() / 1000) } }),
      });
    const send = (proof: string) =>
      resource.protect(() => new Response(null, { status: 204 }))(dpopRequest(token, proof));
    return { jkt, token, resource, signed, send };
  }

  test('a full store refuses new proofs and still refuses replays', async () => {
    const clock = new ManualClock();
    const { token, resource, signed, send } = await replaySetup({
      now: clock.now,
      replayStore: clockedReplayStore(new ReplayCache(1), clock.now),
    });
    const first = await signed(clock.now());
    expect((await send(first)).status).toBe(204);
    expect((await send(await signed(clock.now()))).status).toBe(503);
    await expect(resource.verify(dpopRequest(token, first))).rejects.toMatchObject({
      proofReason: 'replayed',
    });
    clock.advance(180_000);
    expect((await send(await signed(clock.now()))).status).toBe(204);
  });

  const custom: readonly [string, () => Promise<boolean>, number, string | null][] = [
    ['accepts', () => Promise.resolve(true), 204, null],
    [
      'replayed',
      () => Promise.resolve(false),
      401,
      `DPoP error="invalid_dpop_proof", ${WANT_DPOP_ALGS}, ${WANT_METADATA}`,
    ],
    ['unavailable', () => Promise.reject(new Error('store down')), 503, null],
  ];

  test.each(custom)(
    'a custom store that %s decides proof use',
    async (_name, answer, status, challenge) => {
      const seen: [string, number][] = [];
      const store: ReplayStore = {
        remember: (key, expiresAt) => {
          seen.push([key, expiresAt.getTime()]);
          return answer();
        },
      };
      const { jkt, signed, send } = await replaySetup({ replayStore: store });
      const issued = new Date(Math.floor(Date.now() / 1000) * 1000);
      const proof = await signed(issued);
      const response = await send(proof);
      expect(response.status).toBe(status);
      expect(response.headers.get('www-authenticate')).toBe(challenge);
      const { jti } = decodeJwt(proof);
      expect(seen).toEqual([[`${jkt}.${String(jti)}`, issued.getTime() + 120_000]]);
    },
  );
});
