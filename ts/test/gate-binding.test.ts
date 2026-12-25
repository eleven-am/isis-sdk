import { describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { InvalidTokenError, ReplayUnavailableError } from '../src/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

const LIBRARY = `${ORIGIN}/library`;

async function newGate(options = {}) {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect(options);
  return { fake, gate: issuer.gate(ORIGIN) };
}

function requestTo(method: string, url: string, assertion: string): Request {
  return new Request(url, { method, headers: { 'x-isis-assertion': assertion } });
}

describe('gate request binding', () => {
  test.each([
    ['matching request', 'GET', LIBRARY, true],
    ['query string ignored', 'GET', `${LIBRARY}?page=2`, true],
    ['other method', 'POST', LIBRARY, false],
    ['other path', 'GET', `${ORIGIN}/admin`, false],
  ])('%s', async (_name, method, url, accepted) => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: LIBRARY,
    });
    const outcome = gate.verify(requestTo(method, url, assertion));
    if (accepted) {
      await expect(outcome).resolves.toMatchObject({ subject: 'user-1' });
    } else {
      await expect(outcome).rejects.toBeInstanceOf(InvalidTokenError);
    }
  });

  test('refuses a bound assertion when only headers are given', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: LIBRARY,
    });
    await expect(gate.verify({ 'x-isis-assertion': assertion })).rejects.toBeInstanceOf(
      InvalidTokenError,
    );
  });

  test('accepts an assertion without htm and htu', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(
      gate.verify(requestTo('POST', `${ORIGIN}/anything`, assertion)),
    ).resolves.toMatchObject({ subject: 'user-1' });
  });
});

describe('gate replay protection', () => {
  test('refuses the same assertion the second time', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await gate.verify(gateRequest(assertion));
    await expect(gate.verify(gateRequest(assertion))).rejects.toBeInstanceOf(InvalidTokenError);
  });

  test('fails closed when the replay store cannot record', async () => {
    const replayStore = { remember: () => Promise.reject(new Error('the replay cache is full')) };
    const { fake, gate } = await newGate({ replayStore });
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(gate.verify(gateRequest(assertion))).rejects.toBeInstanceOf(
      ReplayUnavailableError,
    );
  });
});
