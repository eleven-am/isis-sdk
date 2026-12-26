import { describe, expect, test } from 'vitest';
import { hasGroup, InvalidTokenError, standardProfile } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { TYPE_ASSERTION } from '../src/profile.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

async function isisGate() {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  return { fake, gate: issuer.gate(ORIGIN) };
}

async function assertionWith(fake: FakeIssuer, claims: Record<string, unknown>): Promise<Request> {
  return gateRequest(
    await fake.sign(TYPE_ASSERTION, {
      ...fake.standardClaims(ORIGIN, 60),
      htm: 'GET',
      htu: ORIGIN + '/',
      sub: 'user-1',
      credential: 'session',
      subject_type: 'user',
      ...claims,
    }),
  );
}

describe('caller credentialExpires', () => {
  test('is read from the assertion claim', async () => {
    const { fake, gate } = await isisGate();
    const deadline = new Date(Math.floor(Date.now() / 1000) * 1000 + 600_000);
    const request = gateRequest(
      await fake.assertionFor(ORIGIN, { ...userCaller(), credentialExpires: deadline }),
    );
    expect((await gate.verify(request)).credentialExpires).toEqual(deadline);
  });

  test('is undefined without the claim', async () => {
    const { fake, gate } = await isisGate();
    const caller = await gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    expect(caller.credentialExpires).toBeUndefined();
  });

  test('truncates a float to seconds', async () => {
    const { fake, gate } = await isisGate();
    const caller = await gate.verify(await assertionWith(fake, { credential_exp: 1893456000.75 }));
    expect(caller.credentialExpires).toEqual(new Date(1893456000_000));
  });

  test.each([0.5, -0.5])('treats %s as unknown', async (claim) => {
    const { fake, gate } = await isisGate();
    const caller = await gate.verify(await assertionWith(fake, { credential_exp: claim }));
    expect(caller.credentialExpires).toBeUndefined();
  });

  test.each([
    ['beyond year 9999', 253402300800],
    ['beyond int64', 1e30],
    ['far negative', -1e30],
  ])('is malformed when %s', async (_name, claim) => {
    const { fake, gate } = await isisGate();
    await expect(
      gate.verify(await assertionWith(fake, { credential_exp: claim })),
    ).rejects.toMatchObject({ reason: 'malformed' });
  });

  test.each([
    ['a string', 'soon'],
    ['a numeric string', '1893456000'],
    ['null', null],
  ])('is malformed as %s under the isis profile', async (_name, claim) => {
    const { fake, gate } = await isisGate();
    await expect(
      gate.verify(await assertionWith(fake, { credential_exp: claim })),
    ).rejects.toMatchObject({ reason: 'malformed' });
    await expect(
      gate.verify(await assertionWith(fake, { credential_exp: claim })),
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });

  test.each([
    ['a number', 1893456000],
    ['a string', 'soon'],
    ['null', null],
  ])('is left unset by a standard profile when it is %s', async (_name, claim) => {
    const fake = await FakeIssuer.create();
    const issuer = await fake.connect({
      profile: standardProfile({
        accessTokenTypes: ['JWT'],
        assertionType: 'JWT',
        assertionHeader: 'x-assertion',
      }),
    });
    const assertion = await fake.standardAssertion({
      audience: 'app.example.com',
      type: '',
      claims: { sub: 'user-1', credential_exp: claim },
    });
    const caller = await issuer
      .gate('app.example.com')
      .verify(new Headers({ 'x-assertion': assertion }));
    expect(caller.credentialExpires).toBeUndefined();
  });
});

describe('hasGroup', () => {
  test('reports membership', () => {
    const caller = { ...userCaller(), groups: ['staff', 'ops'] };
    expect(hasGroup(caller, 'ops')).toBe(true);
    expect(hasGroup(caller, 'admin')).toBe(false);
    expect(hasGroup({ ...caller, groups: [] }, '')).toBe(false);
  });
});
