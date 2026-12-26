import { createHmac } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { hasScope, KeysUnavailableError, NoCredentialError } from '../src/index.js';
import type { InvalidTokenReason } from '../src/index.js';
import { gateRequest, omit, ORIGIN, sleep, userCaller } from './helpers.js';

const encode = (text: string): string => Buffer.from(text).toString('base64url');

async function newGate(options = {}) {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect(options);
  return { fake, gate: issuer.gate(ORIGIN) };
}

describe('gate', () => {
  test('verifies assertion into caller', async () => {
    const { fake, gate } = await newGate();
    const caller = await gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    expect(caller).toMatchObject({
      subject: 'user-1',
      kind: 'user',
      credential: 'session',
      clientId: 'web',
      groups: ['staff'],
      person: { email: 'ada@example.com', emailVerified: true, familyName: 'Lovelace' },
    });
    expect(hasScope(caller, 'write')).toBe(true);
    expect(hasScope(caller, 'admin')).toBe(false);
    expect(caller.tokenId).toBeTruthy();
    expect(caller.expiresAt && caller.expiresAt.getTime() > Date.now()).toBe(true);
  });

  test('verifies service assertion', async () => {
    const { fake, gate } = await newGate();
    const service = {
      subject: 'svc-1',
      kind: 'service' as const,
      credential: 'oauth' as const,
      clientId: 'svc',
      scopes: ['read'],
      groups: [],
      groupsStated: false,
      service: { name: 'Reports', slug: 'reports', ownerId: 'owner-1' },
      claims: {},
    };
    const caller = await gate.verify(gateRequest(await fake.assertionFor(ORIGIN, service)));
    expect(caller.kind).toBe('service');
    expect(caller.service).toEqual({ name: 'Reports', slug: 'reports', ownerId: 'owner-1' });
    expect(caller.person).toBeUndefined();
  });

  test('requires a full request for isis assertions', async () => {
    const { fake, gate } = await newGate();
    await expect(
      gate.verify({ 'X-Isis-Assertion': await fake.assertionFor(ORIGIN, userCaller()) }),
    ).rejects.toMatchObject({ reason: 'malformed' });
    await expect(
      gate.verify(
        new Headers({ 'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()) }),
      ),
    ).rejects.toMatchObject({ reason: 'malformed' });
  });

  test('protect refuses plain headers without assertion', async () => {
    const { gate } = await newGate();
    const request = new Request(`${ORIGIN}/`, {
      headers: {
        'x-isis-user-id': 'user-1',
        'x-isis-subject-type': 'user',
        'x-isis-scopes': 'admin',
      },
    });
    let called = false;
    const response = await gate.protect(() => {
      called = true;
      return new Response(null, { status: 204 });
    })(request);
    expect(response.status).toBe(401);
    expect(called).toBe(false);
    await expect(gate.verify(request)).rejects.toBeInstanceOf(NoCredentialError);
  });

  test('protect puts the caller in the handler', async () => {
    const { fake, gate } = await newGate();
    let seen: string | undefined;
    await gate.protect((_request, caller) => {
      seen = caller.subject;
      return new Response(null);
    })(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    expect(seen).toBe('user-1');
  });

  test('rejects forged and mismatched assertions', async () => {
    const { fake, gate } = await newGate();
    const claims = (lifetime: number, extra: Record<string, unknown> = {}) => ({
      ...fake.standardClaims(ORIGIN, lifetime),
      sub: 'user-1',
      subject_type: 'user',
      credential: 'session',
      ...extra,
    });
    const hour = Math.floor(Date.now() / 1000) + 3600;
    const hs256Signing = `${encode('{"alg":"HS256","typ":"isis-assertion+jwt"}')}.${encode(JSON.stringify(claims(60)))}`;
    const cases: [string, string, InvalidTokenReason][] = [
      [
        'wrong audience',
        await fake.assertionFor('https://other.example.com', userCaller()),
        'wrong_aud',
      ],
      [
        'wrong type',
        await fake.accessToken({ resource: ORIGIN, caller: userCaller() }),
        'wrong_typ',
      ],
      ['expired', await fake.sign('isis-assertion+jwt', claims(-3600)), 'expired'],
      [
        'wrong issuer',
        await fake.sign('isis-assertion+jwt', claims(60, { iss: 'https://elsewhere.example' })),
        'wrong_iss',
      ],
      [
        'not yet valid',
        await fake.sign('isis-assertion+jwt', claims(60, { nbf: hour, iat: hour })),
        'not_yet_valid',
      ],
      [
        'alg none',
        `${encode('{"alg":"none","typ":"isis-assertion+jwt"}')}.${encode(JSON.stringify(claims(60)))}.`,
        'disallowed_alg',
      ],
      [
        'hs256 with public key',
        `${hs256Signing}.${createHmac('sha256', 'public-key').update(hs256Signing).digest('base64url')}`,
        'disallowed_alg',
      ],
      ['garbage', 'not-a-jwt', 'malformed'],
    ];
    for (const [name, assertion, reason] of cases) {
      await expect(gate.verify(gateRequest(assertion)), name).rejects.toMatchObject({ reason });
    }
  });

  test('rejects tampered signature', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    const tampered = `${assertion.slice(0, -4)}AAAA`;
    await expect(gate.verify(gateRequest(tampered))).rejects.toMatchObject({
      reason: 'bad_signature',
    });
  });

  test('refetches keys once for a rotated key', async () => {
    const { fake, gate } = await newGate({ keyRefetchIntervalMs: 100 });
    await gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    const before = fake.jwksFetches;
    await fake.rotateKey();
    await sleep(200);
    await gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    expect(fake.jwksFetches - before).toBe(1);
  });

  test('reports unavailable keys as service unavailable', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    fake.close();
    let called = false;
    const response = await gate.protect(() => {
      called = true;
      return new Response(null);
    })(gateRequest(assertion));
    expect(response.status).toBe(503);
    expect(called).toBe(false);
    await expect(gate.verify(gateRequest(assertion))).rejects.toBeInstanceOf(KeysUnavailableError);
  });

  test('assertion without subject_type or credential is malformed', async () => {
    const { fake, gate } = await newGate();
    for (const missing of ['subject_type', 'credential']) {
      const claims = omit(
        {
          ...fake.standardClaims(ORIGIN, 3600),
          sub: 'user-1',
          subject_type: 'user',
          credential: 'session',
          client_id: 'web',
        },
        missing,
      );
      const assertion = await fake.sign('isis-assertion+jwt', claims);
      await expect(gate.verify(gateRequest(assertion)), missing).rejects.toMatchObject({
        reason: 'malformed',
      });
    }
  });

  test('gate and resource normalise their address the same way', async () => {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect();
    const gate = issuer.gate('HTTPS://App.Example.com:443/');
    await expect(
      gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller()))),
    ).resolves.toBeDefined();
  });
});
