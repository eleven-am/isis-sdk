import { describe, expect, test } from 'vitest';
import { IsisError } from '../src/index.js';
import { gateRequest, ORIGIN } from './helpers.js';
import { connected, expectReason, keycloak, POMERIUM_HEADER, pomerium } from './profileworld.js';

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

describe('profile claims that are not strings', () => {
  test('are absent, not malformed, and string claims are kept', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const gate = issuer.gate('app.example.com');
    const verify = async (claims: Record<string, unknown>) =>
      gate.verify(
        new Headers({
          [POMERIUM_HEADER]: await fake.standardAssertion({
            audience: 'app.example.com',
            type: '',
            claims,
          }),
        }),
      );
    const odd = await verify({
      sub: 'user-1',
      email: 42,
      name: { first: 'Ada' },
      given_name: 7,
      family_name: ['x'],
      picture: true,
    });
    expect(odd.person?.email).toBeUndefined();
    expect(odd.person?.name).toBeUndefined();
    expect(odd.person?.givenName).toBeUndefined();
    expect(odd.person?.familyName).toBeUndefined();
    expect(odd.person?.picture).toBeUndefined();
    const plain = await verify({ sub: 'user-1', email: 'ada@example.com' });
    expect(plain.person?.email).toBe('ada@example.com');
  });
});

describe('gate assertion reuse under the standard profile', () => {
  test('accepts the same assertion on every request', async () => {
    const { fake, issuer } = await connected(pomerium(), { signingAlgorithm: 'ES256' });
    const gate = issuer.gate('app.example.com');
    const assertion = await fake.standardAssertion({
      audience: 'app.example.com',
      type: '',
      claims: { sub: 'user-9' },
    });
    const headers = new Headers({ [POMERIUM_HEADER]: assertion });
    await expect(gate.verify(headers)).resolves.toMatchObject({ subject: 'user-9' });
    await expect(gate.verify(headers)).resolves.toMatchObject({ subject: 'user-9' });
  });
});
