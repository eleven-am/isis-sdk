import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, test } from 'vitest';
import { UntrustedSourceError } from '../src/index.js';
import type { Caller } from '../src/index.js';
import { callerOf, optionalGateMiddleware } from '../src/node.js';
import { FakeIssuer } from '../src/testing/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

const VARY = 'Cookie, Authorization';

async function world(options: { trustedProxies?: string[] } = {}) {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  return { fake, gate: issuer.gate(ORIGIN, options) };
}

function withHeaders(request: Request, headers: Record<string, string>): Request {
  const merged = new Headers(request.headers);
  for (const [name, value] of Object.entries(headers)) {
    merged.set(name, value);
  }
  return new Request(request.url, { headers: merged });
}

describe('optional gate', () => {
  test('an absent or empty assertion is anonymous', async () => {
    const { gate } = await world();
    expect(await gate.verifyOptional(gateRequest(''))).toBeUndefined();
    const empty = withHeaders(gateRequest(''), { 'x-isis-assertion': '', 'x-isis-user-id': '' });
    expect(await gate.verifyOptional(empty)).toBeUndefined();
  });

  test('a valid assertion returns its caller', async () => {
    const { fake, gate } = await world();
    const caller = await gate.verifyOptional(
      gateRequest(await fake.assertionFor(ORIGIN, userCaller())),
    );
    expect(caller?.subject).toBe('user-1');
  });

  test('a present but invalid assertion is never anonymous', async () => {
    const { fake, gate } = await world();
    const wrongAudience = await fake.assertionFor('https://other.example.com', userCaller());
    for (const assertion of ['not-a-jwt', wrongAudience]) {
      await expect(gate.verifyOptional(gateRequest(assertion))).rejects.toMatchObject({
        name: expect.stringContaining('InvalidToken') as string,
      });
    }
  });

  test('a replayed assertion is refused', async () => {
    const { fake, gate } = await world();
    const request = gateRequest(await fake.assertionFor(ORIGIN, userCaller()));
    await gate.verifyOptional(request);
    await expect(gate.verifyOptional(request)).rejects.toMatchObject({ reason: 'replayed' });
  });

  test('an assertion for another method is refused', async () => {
    const { fake, gate } = await world();
    const post = new Request(`${ORIGIN}/`, {
      method: 'POST',
      headers: { 'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()) },
    });
    await expect(gate.verifyOptional(post)).rejects.toMatchObject({ reason: 'wrong_htm' });
  });

  test('identity headers without an assertion are refused', async () => {
    const { gate } = await world();
    for (const name of ['x-isis-user-id', 'x-isis-scopes', 'x_isis_user_id']) {
      await expect(
        gate.verifyOptional({ headers: { [name]: 'user-1' }, method: 'GET', url: `${ORIGIN}/` }),
      ).rejects.toMatchObject({ reason: 'malformed' });
    }
  });

  test('an untrusted peer is refused first', async () => {
    const { fake, gate } = await world({ trustedProxies: ['10.0.0.0/8'] });
    const requests = [
      gateRequest(''),
      gateRequest('not-a-jwt'),
      withHeaders(gateRequest(''), { 'x-isis-user-id': 'user-1' }),
      gateRequest(await fake.assertionFor(ORIGIN, userCaller())),
    ];
    for (const request of requests) {
      await expect(gate.verifyOptional(request, '192.168.1.1:4000')).rejects.toBeInstanceOf(
        UntrustedSourceError,
      );
    }
  });
});

describe('protectOptional', () => {
  test('runs the handler without a caller for an anonymous request and sets Vary', async () => {
    const { gate } = await world();
    const seen: (Caller | undefined)[] = [];
    const handler = gate.protectOptional((_request, caller) => {
      seen.push(caller);
      return new Response('hello');
    });
    const response = await handler(gateRequest(''));
    expect([response.status, await response.text(), seen]).toEqual([200, 'hello', [undefined]]);
    expect(response.headers.get('vary')).toBe(VARY);
  });

  test('passes the caller of a valid assertion', async () => {
    const { fake, gate } = await world();
    const handler = gate.protectOptional((_request, caller) => new Response(caller?.subject));
    const response = await handler(gateRequest(await fake.assertionFor(ORIGIN, userCaller())));
    expect(await response.text()).toBe('user-1');
    expect(response.headers.get('vary')).toBe(VARY);
  });

  test('refuses what the required handler refuses, without calling the handler', async () => {
    const { gate } = await world({ trustedProxies: ['10.0.0.0/8'] });
    let called = false;
    const handler = gate.protectOptional(
      () => {
        called = true;
        return new Response(null);
      },
      () => '10.1.1.1',
    );
    const invalid = await handler(gateRequest('not-a-jwt'));
    const identity = await handler(withHeaders(gateRequest(''), { 'x-isis-user-id': 'u' }));
    const untrusted = await gate.protectOptional(() => new Response(null))(gateRequest(''));
    expect([invalid.status, identity.status, untrusted.status, called]).toEqual([
      401,
      401,
      403,
      false,
    ]);
  });
});

const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

async function listen(listener: (request: IncomingMessage, response: ServerResponse) => void) {
  const server = createServer(listener);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
}

describe('optionalGateMiddleware', () => {
  async function serveOptional() {
    const { fake, gate } = await world();
    const base = await listen((request, response) => {
      optionalGateMiddleware(gate)(request, response, () => {
        response.end(callerOf(request)?.subject ?? 'anonymous');
      });
    });
    return { fake, base };
  }

  test('lets an anonymous request through with no caller and sets Vary', async () => {
    const { base } = await serveOptional();
    const response = await fetch(base);
    expect([response.status, await response.text()]).toEqual([200, 'anonymous']);
    expect(response.headers.get('vary')).toBe(VARY);
  });

  test('exposes the caller of a valid assertion', async () => {
    const { fake, base } = await serveOptional();
    const response = await fetch(base, {
      headers: { 'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()) },
    });
    expect(await response.text()).toBe('user-1');
  });

  test('refuses an invalid assertion and identity headers without one', async () => {
    const { base } = await serveOptional();
    const invalid = await fetch(base, { headers: { 'x-isis-assertion': 'not-a-jwt' } });
    const identity = await fetch(base, { headers: { 'x-isis-user-id': 'user-1' } });
    expect([invalid.status, identity.status]).toEqual([401, 401]);
  });
});
