import { describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { InvalidTokenError, ReplayUnavailableError } from '../src/index.js';
import { ReplayCache, clockedReplayStore } from '../src/replay.js';
import { ManualClock } from './appworld.js';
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

describe('gate binding edge cases', () => {
  test.each([
    ['htm only', { htm: 'GET' }],
    ['htu only', { htu: LIBRARY }],
  ])('refuses an assertion bound by %s as malformed', async (_name, binding) => {
    const fake = await FakeIssuer.create();
    const gate = (await fake.connect()).gate(ORIGIN);
    const assertion = await fake.sign('isis-assertion+jwt', {
      ...fake.standardClaims(ORIGIN, 60),
      sub: 'user-1',
      credential: 'session',
      subject_type: 'user',
      ...binding,
    });
    await expect(gate.verify(requestTo('GET', LIBRARY, assertion))).rejects.toMatchObject({
      reason: 'malformed',
    });
  });

  test('distinguishes the wrong method from the wrong URL', async () => {
    const { fake, gate } = await newGate();
    const bound = { method: 'GET', url: LIBRARY };
    const method = await fake.assertionBoundTo(ORIGIN, userCaller(), bound);
    await expect(gate.verify(requestTo('POST', LIBRARY, method))).rejects.toMatchObject({
      reason: 'wrong_htm',
    });
    const target = await fake.assertionBoundTo(ORIGIN, userCaller(), bound);
    await expect(gate.verify(requestTo('GET', `${ORIGIN}/admin`, target))).rejects.toMatchObject({
      reason: 'wrong_htu',
    });
  });

  test('reads a header map that names headers, method and url as headers', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(
      gate.verify({ headers: 'x', method: 'GET', url: '/', 'x-isis-assertion': assertion }),
    ).resolves.toMatchObject({ subject: 'user-1' });
    await expect(gate.verify({ headers: 'x', method: 'GET', url: '/' })).rejects.toMatchObject({
      name: 'NoCredentialError',
    });
  });

  test('a fetch Request upper-cases a standard method before the gate sees it', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: LIBRARY,
    });
    await expect(gate.verify(requestTo('get', LIBRARY, assertion))).resolves.toMatchObject({
      subject: 'user-1',
    });
  });
});

function expiryOf(assertion: string): number {
  const payload = JSON.parse(
    Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString(),
  ) as { exp: number };
  return payload.exp;
}

describe('gate replay retention', () => {
  test.each([
    ['default leeway', undefined, 30],
    ['custom leeway', 45, 45],
  ])('remembers an assertion past exp plus the %s', async (_name, configured, leeway) => {
    const remembered: Date[] = [];
    const replayStore = {
      remember: (_key: string, expiresAt: Date) => {
        remembered.push(expiresAt);
        return Promise.resolve(true);
      },
    };
    const { fake, gate } = await newGate(
      configured === undefined ? { replayStore } : { replayStore, leewaySeconds: configured },
    );
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await gate.verify(gateRequest(assertion));
    const lastAccepted = (expiryOf(assertion) + leeway) * 1000;
    expect(remembered.map((at) => at.getTime())).toEqual([lastAccepted + 1]);
  });

  test('refuses a replay up to the last instant the verifier accepts', async () => {
    const leeway = 45;
    const clock = new ManualClock();
    const replayStore = clockedReplayStore(new ReplayCache(), clock.now);
    const { fake, gate } = await newGate({ now: clock.now, leewaySeconds: leeway, replayStore });
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await gate.verify(gateRequest(assertion));
    const lastAccepted = (expiryOf(assertion) + leeway) * 1000;
    for (const [label, instant] of [
      ['a second before', lastAccepted - 1000],
      ['exactly at', lastAccepted],
    ] as const) {
      clock.advance(instant - clock.now().getTime());
      await expect(gate.verify(gateRequest(assertion)), label).rejects.toMatchObject({
        reason: 'replayed',
      });
    }
    clock.advance(1);
    await expect(gate.verify(gateRequest(assertion))).rejects.toMatchObject({ reason: 'expired' });
  });
});
