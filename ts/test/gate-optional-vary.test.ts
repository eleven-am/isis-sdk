import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, test } from 'vitest';
import { InvalidTokenError } from '../src/index.js';
import { callerOf, optionalGateMiddleware } from '../src/node.js';
import { FakeIssuer } from '../src/testing/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

async function world() {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  return { fake, gate: issuer.gate(ORIGIN) };
}

function withHeaders(request: Request, headers: [string, string][]): Request {
  const merged = new Headers(request.headers);
  for (const [name, value] of headers) {
    merged.append(name, value);
  }
  return new Request(request.url, { headers: merged });
}

describe('optional gate identity headers', () => {
  test('the vary hint and other non-identity headers are not identity', async () => {
    const { gate } = await world();
    const request = withHeaders(gateRequest(''), [
      ['x-isis-vary', 'Cookie, Authorization'],
      ['x-isis-user-id', ''],
      ['x-isis-other', 'anything'],
    ]);
    expect(await gate.verifyOptional(request)).toBeUndefined();
  });

  test('an identity header sent twice with only the first empty is refused', async () => {
    const { gate } = await world();
    const request = withHeaders(gateRequest(''), [
      ['x-isis-user-id', ''],
      ['x-isis-user-id', 'user-1'],
    ]);
    await expect(gate.verifyOptional(request)).rejects.toMatchObject({ reason: 'malformed' });
  });

  test('an expired assertion is refused, not anonymous', async () => {
    const { fake, gate } = await world();
    const assertion = await fake.sign('isis-assertion+jwt', {
      ...fake.standardClaims(ORIGIN, -3600),
      sub: 'user-1',
    });
    await expect(gate.verifyOptional(gateRequest(assertion))).rejects.toMatchObject({
      reason: 'expired',
    });
  });

  test('an assertion bound to another URL is refused, not anonymous', async () => {
    const { fake, gate } = await world();
    const assertion = await fake.assertionBoundTo(ORIGIN, userCaller(), {
      method: 'GET',
      url: `${ORIGIN}/admin`,
    });
    const request = new Request(`${ORIGIN}/library`, {
      headers: { 'x-isis-assertion': assertion },
    });
    const refused: unknown = await gate
      .verifyOptional(request)
      .catch((failure: unknown) => failure);
    expect(refused).toBeInstanceOf(InvalidTokenError);
    expect(refused).toMatchObject({ reason: 'wrong_htu' });
  });
});

describe('protectOptional Vary', () => {
  test('a refusal carries Vary', async () => {
    const { gate } = await world();
    const response = await gate.protectOptional(() => new Response(null))(gateRequest('not-a-jwt'));
    expect([response.status, response.headers.get('vary')]).toEqual([401, 'Cookie, Authorization']);
  });

  test('merges with the Vary the handler sets, without duplicates', async () => {
    const { gate } = await world();
    const varied = (vary: string) =>
      gate.protectOptional(() => new Response(null, { headers: { vary } }))(gateRequest(''));
    expect((await varied('Accept-Language')).headers.get('vary')).toBe(
      'Accept-Language, Cookie, Authorization',
    );
    expect((await varied('accept-language, cookie')).headers.get('vary')).toBe(
      'accept-language, cookie, Authorization',
    );
    expect((await varied('*')).headers.get('vary')).toBe('*');
  });

  test('merges into a response whose headers are immutable', async () => {
    const { gate } = await world();
    const redirect = Response.redirect(`${ORIGIN}/elsewhere`, 302);
    const response = await gate.protectOptional(() => redirect)(gateRequest(''));
    expect([response.status, response.headers.get('vary')]).toEqual([302, 'Cookie, Authorization']);
  });

  test('a response from fetch keeps status, headers and body, and loses url and redirected only when rebuilt', async () => {
    const { gate } = await world();
    const upstream = createServer((request, response) => {
      if (request.url === '/old') {
        response.writeHead(302, { location: '/new' }).end();
        return;
      }
      response.writeHead(200, { vary: 'Origin', 'x-other': 'kept' }).end('upstream body');
    });
    servers.push(upstream);
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${String((upstream.address() as AddressInfo).port)}`;
    const fetched = await fetch(`${origin}/old`);
    expect([fetched.url, fetched.redirected]).toEqual([`${origin}/new`, true]);
    const rebuilt = headersAreImmutable(fetched);
    const response = await gate.protectOptional(() => fetched)(gateRequest(''));
    expect([
      response.status,
      response.headers.get('vary'),
      response.headers.get('x-other'),
      await response.text(),
    ]).toEqual([200, 'Origin, Cookie, Authorization', 'kept', 'upstream body']);
    expect([response.url, response.redirected]).toEqual(
      rebuilt ? ['', false] : [`${origin}/new`, true],
    );
  });

  test('passes through a response the runtime cannot rebuild', async () => {
    const { gate } = await world();
    const upgrade = Response.error();
    Object.defineProperty(upgrade, 'status', { value: 101 });
    const response = await gate.protectOptional(() => upgrade)(gateRequest(''));
    expect(response).toBe(upgrade);
  });
});

const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

async function serveOptional(
  application: (request: IncomingMessage, response: ServerResponse) => void,
) {
  const { fake, gate } = await world();
  const server = createServer((request, response) => {
    optionalGateMiddleware(gate)(request, response, () => {
      application(request, response);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { fake, base: `http://127.0.0.1:${String((server.address() as AddressInfo).port)}` };
}

interface Outcome {
  status: number;
  vary: string | null;
  other: string | null;
  body: string;
}

/**
 * Whether the runtime refuses changes to the response's headers: Node's fetch does, Bun's does
 * not, and only such a response is rebuilt by the gate.
 */
function headersAreImmutable(response: Response): boolean {
  try {
    response.headers.append('x-probe', 'probe');
    response.headers.delete('x-probe');
    return false;
  } catch {
    return true;
  }
}

/** What a client sees from the application's response, served without and with the gate. */
async function outcomeWithAndWithoutGate(
  application: (response: ServerResponse) => void,
): Promise<{ withoutGate: Outcome; withGate: Outcome }> {
  const attempt = (response: ServerResponse) => {
    try {
      application(response);
    } catch (error) {
      response.statusCode = 500;
      response.end((error as NodeJS.ErrnoException).code);
    }
  };
  const plain = createServer((_request, response) => {
    attempt(response);
  });
  servers.push(plain);
  await new Promise<void>((resolve) => plain.listen(0, '127.0.0.1', resolve));
  const { base } = await serveOptional((_request, response) => {
    attempt(response);
  });
  const outcomeOf = async (url: string): Promise<Outcome> => {
    const reply = await fetch(url);
    return {
      status: reply.status,
      vary: reply.headers.get('vary'),
      other: reply.headers.get('x-other'),
      body: await reply.text(),
    };
  };
  return {
    withoutGate: await outcomeOf(
      `http://127.0.0.1:${String((plain.address() as AddressInfo).port)}`,
    ),
    withGate: await outcomeOf(base),
  };
}

describe('optionalGateMiddleware Vary', () => {
  test('a refusal carries Vary', async () => {
    const { base } = await serveOptional((_request, response) => response.end());
    const response = await fetch(base, { headers: { 'x-isis-assertion': 'not-a-jwt' } });
    expect([response.status, response.headers.get('vary')]).toEqual([401, 'Cookie, Authorization']);
  });

  test('merges with a Vary the application sets before writing', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.setHeader('vary', 'Accept-Language');
      response.end('ok');
    });
    expect((await fetch(base)).headers.get('vary')).toBe('Accept-Language, Cookie, Authorization');
  });

  test('merges with a Vary passed to writeHead', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.writeHead(200, { Vary: 'Origin' });
      response.end('ok');
    });
    expect((await fetch(base)).headers.get('vary')).toBe('Origin, Cookie, Authorization');
  });

  test('merges with a Vary in a flat writeHead array', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.writeHead(200, ['Vary', 'Origin', 'X-Other', 'kept']);
      response.end('ok');
    });
    const response = await fetch(base);
    expect([response.headers.get('vary'), response.headers.get('x-other')]).toEqual([
      'Origin, Cookie, Authorization',
      'kept',
    ]);
  });

  test('lets the writeHead Vary win over setHeader, as Node does, and merges into the winner', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.setHeader('vary', 'Accept-Language');
      response.writeHead(200, { Vary: 'Origin' });
      response.end('ok');
    });
    expect((await fetch(base)).headers.get('vary')).toBe('Origin, Cookie, Authorization');
  });

  test('merges with a Vary in the (status, message, headers) form', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.writeHead(200, 'Fine', { Vary: 'Origin', 'X-Other': 'kept' });
      response.end('ok');
    });
    const response = await fetch(base);
    expect([response.headers.get('vary'), response.headers.get('x-other')]).toEqual([
      'Origin, Cookie, Authorization',
      'kept',
    ]);
  });

  test('leaves an undefined Vary value to Node, as without the gate, and still varies', async () => {
    const attempt = (response: ServerResponse) => {
      try {
        response.writeHead(200, { Vary: undefined } as unknown as Record<string, string>);
        response.end('ok');
      } catch (error) {
        response.statusCode = 500;
        response.end((error as NodeJS.ErrnoException).code);
      }
    };
    const plain = createServer((_request, response) => {
      attempt(response);
    });
    servers.push(plain);
    await new Promise<void>((resolve) => plain.listen(0, '127.0.0.1', resolve));
    const { base } = await serveOptional((_request, response) => {
      attempt(response);
    });
    const outcomeOf = async (url: string) => {
      const reply = await fetch(url);
      return { status: reply.status, vary: reply.headers.get('vary'), body: await reply.text() };
    };
    const withoutGate = await outcomeOf(
      `http://127.0.0.1:${String((plain.address() as AddressInfo).port)}`,
    );
    const withGate = await outcomeOf(base);
    expect([withGate.status, withGate.body]).toEqual([withoutGate.status, withoutGate.body]);
    expect(withGate.vary).toBe('Cookie, Authorization');
  });

  test('keeps the credential names when the application passes a null Vary', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.writeHead(200, { Vary: null } as unknown as Record<string, string>);
      response.end('ok');
    });
    const reply = await fetch(base);
    expect([reply.status, reply.headers.get('vary')]).toEqual([200, 'null, Cookie, Authorization']);
  });

  test('keeps the credential names when a flat writeHead array has a null Vary', async () => {
    const { base } = await serveOptional((_request, response) => {
      response.writeHead(200, ['Vary', null] as unknown as string[]);
      response.end('ok');
    });
    const reply = await fetch(base);
    expect([reply.status, reply.headers.get('vary')]).toEqual([200, 'null, Cookie, Authorization']);
  });

  test('leaves an undefined Vary in a flat writeHead array to Node, as without the gate', async () => {
    const outcome = await outcomeWithAndWithoutGate((response) => {
      response.writeHead(200, ['Vary', undefined] as unknown as string[]);
      response.end('ok');
    });
    expect([outcome.withGate.status, outcome.withGate.body]).toEqual([
      outcome.withoutGate.status,
      outcome.withoutGate.body,
    ]);
    expect(outcome.withGate.vary).toBe('Cookie, Authorization');
  });

  test('leaves a flat writeHead array of odd length to Node, as without the gate', async () => {
    const outcome = await outcomeWithAndWithoutGate((response) => {
      response.writeHead(200, ['X-Other', 'kept', 'Vary']);
      response.end('ok');
    });
    expect([outcome.withGate.status, outcome.withGate.other, outcome.withGate.body]).toEqual([
      outcome.withoutGate.status,
      outcome.withoutGate.other,
      outcome.withoutGate.body,
    ]);
  });

  test('reads an array of [name, value] pairs as Node does, merging into its Vary', async () => {
    const outcome = await outcomeWithAndWithoutGate((response) => {
      response.writeHead(200, [
        ['Vary', 'Origin'],
        ['X-Other', 'kept'],
      ]);
      response.end('ok');
    });
    expect(outcome.withoutGate).toMatchObject({ status: 200, vary: 'Origin', other: 'kept' });
    expect(outcome.withGate).toEqual({
      status: 200,
      vary: 'Origin, Cookie, Authorization',
      other: 'kept',
      body: 'ok',
    });
  });

  test('still exposes the caller to the application', async () => {
    const { fake, base } = await serveOptional((request, response) => {
      response.end(callerOf(request)?.subject ?? 'anonymous');
    });
    const response = await fetch(base, {
      headers: { 'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()) },
    });
    expect(await response.text()).toBe('user-1');
  });
});
