import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, test } from 'vitest';
import { requireScope } from '../src/index.js';
import { callerOf, gateMiddleware, resourceMiddleware, toNodeHandler } from '../src/node.js';
import type { NodeMiddleware } from '../src/node.js';
import { proofThumbprint, FakeIssuer, signDPoPProof } from '../src/testing/index.js';
import { generateKeyPair } from 'jose';
import { ANONYMOUS_CHALLENGE, oauthCaller, ORIGIN, RESOURCE_URI, userCaller } from './helpers.js';

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => {
            resolve();
          });
          server.closeAllConnections();
        }),
    ),
  );
});

async function listen(
  listener: (request: IncomingMessage, response: ServerResponse) => void,
): Promise<string> {
  const server = createServer(listener);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
}

function guarded(middleware: NodeMiddleware, reached: string[]) {
  return (request: IncomingMessage, response: ServerResponse): void => {
    middleware(request, response, (failure) => {
      if (failure !== undefined) {
        response.writeHead(500).end(failure instanceof Error ? failure.message : 'unexpected');
        return;
      }
      const caller = callerOf(request);
      reached.push(caller?.subject ?? 'nobody');
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(caller));
    });
  };
}

async function newIssuer() {
  const fake = await FakeIssuer.create();
  return { fake, issuer: await fake.connect() };
}

describe('node gate middleware', () => {
  test('admits a verified assertion and exposes the caller', async () => {
    const { fake, issuer } = await newIssuer();
    const reached: string[] = [];
    const base = await listen(guarded(gateMiddleware(issuer.gate(ORIGIN)), reached));
    const response = await fetch(base, {
      headers: { 'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()) },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ subject: 'user-1', kind: 'user' });
    expect(reached).toEqual(['user-1']);
  });

  test('refuses a request without an assertion before the next handler', async () => {
    const { issuer } = await newIssuer();
    const reached: string[] = [];
    const base = await listen(guarded(gateMiddleware(issuer.gate(ORIGIN)), reached));
    const response = await fetch(base);
    expect(response.status).toBe(401);
    expect(reached).toEqual([]);
  });

  test('refuses an assertion for another audience', async () => {
    const { fake, issuer } = await newIssuer();
    const reached: string[] = [];
    const base = await listen(guarded(gateMiddleware(issuer.gate(ORIGIN)), reached));
    const response = await fetch(base, {
      headers: {
        'x-isis-assertion': await fake.assertionFor('https://other.example.com', userCaller()),
      },
    });
    expect(response.status).toBe(401);
    expect(reached).toEqual([]);
  });

  test('answers service unavailable when the keys cannot be fetched', async () => {
    const { fake, issuer } = await newIssuer();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    fake.close();
    const base = await listen(guarded(gateMiddleware(issuer.gate(ORIGIN)), []));
    const response = await fetch(base, { headers: { 'x-isis-assertion': assertion } });
    expect(response.status).toBe(503);
  });

  test('hands unexpected failures to next', async () => {
    const { issuer } = await newIssuer();
    const gate = issuer.gate(ORIGIN);
    const boom = new Error('boom');
    gate.verify = () => Promise.reject(boom);
    const base = await listen(guarded(gateMiddleware(gate), []));
    const response = await fetch(base);
    expect(response.status).toBe(500);
    expect(await response.text()).toContain('boom');
  });

  test('callerOf is undefined for a request that was never admitted', async () => {
    const seen: unknown[] = [];
    const base = await listen((request, response) => {
      seen.push(callerOf(request));
      response.end();
    });
    await fetch(base);
    expect(seen).toEqual([undefined]);
  });
});

describe('node resource middleware', () => {
  async function newResource() {
    const { fake, issuer } = await newIssuer();
    const reached: string[] = [];
    const base = await listen(
      guarded(
        resourceMiddleware(issuer.resource({ uri: RESOURCE_URI }), requireScope('read')),
        reached,
      ),
    );
    return { fake, base, reached };
  }

  test('challenges an anonymous request with the metadata address', async () => {
    const { base, reached } = await newResource();
    const response = await fetch(base);
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe(ANONYMOUS_CHALLENGE);
    expect(reached).toEqual([]);
  });

  test('admits a DPoP-bound token with a proof for the public address', async () => {
    const { fake, base, reached } = await newResource();
    const key = await generateKeyPair('ES256', { extractable: true });
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: oauthCaller(),
      thumbprint: await proofThumbprint(key),
    });
    const proof = await signDPoPProof({
      key,
      method: 'POST',
      url: 'https://api.example.com/orders',
      accessToken: token,
    });
    const response = await fetch(`${base}/orders?draft=1`, {
      method: 'POST',
      headers: { authorization: `DPoP ${token}`, dpop: proof },
    });
    expect(response.status).toBe(200);
    expect(reached).toEqual(['user-1']);
    const replay = await fetch(`${base}/orders?draft=1`, {
      method: 'POST',
      headers: { authorization: `DPoP ${token}`, dpop: proof },
    });
    expect(replay.status).toBe(401);
    expect(replay.headers.get('www-authenticate')).toContain('error="invalid_dpop_proof"');
  });

  test('admits a token carrying the required scope', async () => {
    const { fake, base, reached } = await newResource();
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const response = await fetch(base, { headers: { authorization: `Bearer ${token}` } });
    expect(response.status).toBe(200);
    expect(reached).toEqual(['user-1']);
  });

  test('refuses a token without the required scope', async () => {
    const { fake, base, reached } = await newResource();
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: { ...oauthCaller(), scopes: ['write'] },
    });
    const response = await fetch(base, { headers: { authorization: `Bearer ${token}` } });
    expect(response.status).toBe(403);
    expect(response.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
    expect(response.headers.get('www-authenticate')).toContain('scope="read"');
    expect(reached).toEqual([]);
  });

  test('refuses a token that is invalid', async () => {
    const { base } = await newResource();
    const response = await fetch(base, { headers: { authorization: 'Bearer not.a.token' } });
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('error="invalid_token"');
  });
});

describe('toNodeHandler', () => {
  test('passes method, path, headers and body to the web handler', async () => {
    const seen: Record<string, unknown> = {};
    const base = await listen(
      toNodeHandler(async (request) => {
        seen.method = request.method;
        seen.url = request.url;
        seen.cookie = request.headers.get('cookie');
        seen.body = await request.text();
        return new Response('ok', { status: 201, headers: { 'x-answer': '42' } });
      }),
    );
    const response = await fetch(`${base}/things?a=1`, {
      method: 'POST',
      headers: { cookie: 'a=b' },
      body: 'payload',
    });
    expect(response.status).toBe(201);
    expect(response.headers.get('x-answer')).toBe('42');
    expect(await response.text()).toBe('ok');
    expect(seen).toEqual({
      method: 'POST',
      url: `${base}/things?a=1`,
      cookie: 'a=b',
      body: 'payload',
    });
  });

  test('keeps every set-cookie header', async () => {
    const base = await listen(
      toNodeHandler(() => {
        const headers = new Headers();
        headers.append('set-cookie', 'a=1; Path=/');
        headers.append('set-cookie', 'b=2; Path=/');
        return new Response(null, { status: 204, headers });
      }),
    );
    const response = await fetch(base);
    expect(response.headers.getSetCookie()).toEqual(['a=1; Path=/', 'b=2; Path=/']);
  });

  test('builds request urls from the configured public origin', async () => {
    let seen = '';
    const base = await listen(
      toNodeHandler(
        (request) => {
          seen = request.url;
          return new Response(null, { status: 204 });
        },
        { origin: ORIGIN },
      ),
    );
    await fetch(`${base}/logout`);
    expect(seen).toBe(`${ORIGIN}/logout`);
  });

  test('a failing handler destroys the connection instead of hanging', async () => {
    const base = await listen(
      toNodeHandler(() => {
        throw new Error('handler failed');
      }),
    );
    await expect(fetch(base)).rejects.toThrow();
  });
});

describe('node gate middleware with gate options', () => {
  test('answers 403 for an untrusted peer and admits a trusted one', async () => {
    const { fake, issuer } = await newIssuer();
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    const refused = await listen(
      guarded(gateMiddleware(issuer.gate(ORIGIN, { trustedProxies: ['10.0.0.0/8'] })), []),
    );
    expect((await fetch(refused, { headers: { 'x-isis-assertion': assertion } })).status).toBe(403);
    const admitted = await listen(
      guarded(gateMiddleware(issuer.gate(ORIGIN, { trustedProxies: ['127.0.0.0/8'] })), []),
    );
    expect((await fetch(admitted, { headers: { 'x-isis-assertion': assertion } })).status).toBe(
      200,
    );
  });
});
