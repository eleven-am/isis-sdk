import { describe, expect, test } from 'vitest';
import { FakeIssuer } from '../src/testing/index.js';
import { InvalidTokenError, IsisError, ReplayUnavailableError } from '../src/index.js';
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
    await expect(gate.verify({ 'x-isis-assertion': assertion })).rejects.toMatchObject({
      reason: 'malformed',
      message: 'isis: invalid token: malformed: the assertion is bound to a request',
    });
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
      message: 'isis: invalid token: malformed: the assertion needs htm and htu',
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

  test('refuses a header map even when headers are named method and url', async () => {
    const { fake, gate } = await newGate();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    await expect(
      gate.verify({ headers: 'x', method: 'GET', url: '/', 'x-isis-assertion': assertion }),
    ).rejects.toMatchObject({ reason: 'malformed' });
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
    ['custom leeway', 15, 15],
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
    const leeway = 15;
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

describe('strict gate', () => {
  test.each(['htm', 'htu', 'both', 'jti', 'empty jti', 'empty htm'])(
    'rejects missing %s',
    async (name) => {
      const { fake, gate } = await newGate();
      const claims: Record<string, unknown> = {
        ...fake.standardClaims(ORIGIN, 60),
        sub: 'user-1',
        subject_type: 'user',
        credential: 'session',
        htm: 'GET',
        htu: LIBRARY,
      };
      if (name === 'both') {
        delete claims.htm;
        delete claims.htu;
      } else if (name === 'empty htm') {
        claims.htm = '';
      } else if (name === 'empty jti') {
        claims.jti = '';
      } else {
        claims[name] = undefined;
      }
      const assertion = await fake.sign('isis-assertion+jwt', claims);
      await expect(gate.verify(requestTo('GET', LIBRARY, assertion))).rejects.toMatchObject({
        reason: 'malformed',
      });
    },
  );
  test('limits configured leeway to 30 seconds', async () => {
    const fake = await FakeIssuer.create();
    await fake.connect({ leewaySeconds: 30 });
    const result = fake.connect({ leewaySeconds: 30.001 });
    await expect(result).rejects.toBeInstanceOf(IsisError);
    await expect(result).rejects.toThrow(
      'isis: the clock leeway must be between zero and 30 seconds, got 30.001',
    );
  });
});

test('gate public path prefix restores a stripped path', async () => {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  const gate = issuer.gate(ORIGIN, { publicPathPrefix: '/apps/books' });
  for (const path of ['/apps/books/library', '/library', '/apps/books/other']) {
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: ORIGIN + path,
    });
    const request = requestTo('GET', LIBRARY + '?x=1', assertion);
    request.headers.set('X-Forwarded-Prefix', '/untrusted');
    const result = gate.verify(request);
    if (path === '/apps/books/library')
      await expect(result).resolves.toMatchObject({ subject: 'user-1' });
    else await expect(result).rejects.toMatchObject({ reason: 'wrong_htu' });
  }
  for (const publicPathPrefix of [
    '',
    '/',
    '//foreign',
    '/a/',
    '/a/../b',
    '/a?b',
    '/a#x',
    '/a%2fb',
    'relative',
  ]) {
    expect(() => issuer.gate(ORIGIN, { publicPathPrefix })).toThrow();
  }
});

test.each([
  ['/', '/apps/books', true],
  ['/', '/apps/books/', false],
  ['/../admin', '/apps/admin', false],
  ['/%2e%2e/admin', '/apps/admin', false],
  ['library', '/apps/bookslibrary', false],
] as const)('checks a mounted path %s against %s', async (url, target, accept) => {
  const fake = await FakeIssuer.create();
  const gate = (await fake.connect()).gate(ORIGIN, { publicPathPrefix: '/apps/books' });
  const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
    method: 'GET',
    url: ORIGIN + target,
  });
  const result = gate.verify({ method: 'GET', url, headers: { 'x-isis-assertion': assertion } });
  if (accept) await expect(result).resolves.toMatchObject({ subject: 'user-1' });
  else await expect(result).rejects.toMatchObject({ reason: 'wrong_htu' });
});

test.each(['/../admin', '/%2e%2e/admin'])(
  'Fetch normalizes %s before the gate restores the mount',
  async (path) => {
    const fake = await FakeIssuer.create();
    const gate = (await fake.connect()).gate(ORIGIN, { publicPathPrefix: '/apps/books' });
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: ORIGIN + '/apps/books/admin',
    });
    const request = requestTo('GET', ORIGIN + path, assertion);
    expect(request.url).toBe(ORIGIN + '/admin');
    await expect(
      gate.verify({ method: 'GET', url: path, headers: request.headers }),
    ).rejects.toMatchObject({ reason: 'wrong_htu' });
    await expect(gate.verify(request)).resolves.toMatchObject({ subject: 'user-1' });
  },
);

test('gate capacity returns 503', async () => {
  const { fake, gate } = await newGate({
    replayStore: clockedReplayStore(new ReplayCache(1), () => new Date()),
  });
  const handler = gate.protect(() => new Response(null, { status: 204 }));
  for (const status of [204, 503]) {
    const token = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: LIBRARY,
    });
    expect((await handler(requestTo('GET', LIBRARY, token))).status).toBe(status);
  }
});
