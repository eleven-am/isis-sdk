import { describe, expect, test } from 'vitest';
import { clientSecret, IsisError, privateKey } from '../src/index.js';
import type { ClientAuth, FetchLike, ServiceConfig } from '../src/index.js';
import { accessTokenHash, FakeIssuer, proofOf } from '../src/testing/index.js';
import type { DPoPProof, FakeClient } from '../src/testing/index.js';

const RESOURCE_URI = 'https://api.example.com/v1';
const RESOURCE_HOST = 'api.example.com';

type ResourceHandler = (request: Request) => Response | Promise<Response>;

interface ServiceWorld {
  readonly fake: FakeIssuer;
  readonly service: ReturnType<Awaited<ReturnType<FakeIssuer['connect']>>['service']>;
  readonly serveResource: (handler: ResourceHandler) => void;
  readonly breakTokenEndpoint: (broken: boolean) => void;
}

async function newServiceWorld(
  auth: ClientAuth,
  registration: FakeClient,
  extra: Partial<ServiceConfig> = {},
): Promise<ServiceWorld> {
  const fake = await FakeIssuer.create();
  fake.registerClient(registration);
  let resource: ResourceHandler = () => new Response('no resource', { status: 404 });
  let tokenEndpointBroken = false;
  const routed: FetchLike = (input, init) => {
    const request = new Request(input, init);
    if (tokenEndpointBroken && new URL(request.url).pathname === '/oauth2/token') {
      return Promise.reject(new TypeError('connection reset'));
    }
    return new URL(request.url).host === RESOURCE_HOST
      ? Promise.resolve(resource(request))
      : fake.fetch(request.url, init);
  };
  const issuer = await fake.connect({ fetch: routed });
  return {
    fake,
    service: issuer.service({ clientId: registration.id, auth, ...extra }),
    serveResource: (handler) => {
      resource = handler;
    },
    breakTokenEndpoint: (broken) => {
      tokenEndpointBroken = broken;
    },
  };
}

function secretWorld(extra: Partial<ServiceConfig> = {}): Promise<ServiceWorld> {
  return newServiceWorld(clientSecret('s3cret'), { id: 'svc', secret: 's3cret' }, extra);
}

async function dpopWorld(): Promise<ServiceWorld> {
  const dpopKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  return secretWorld({ dpopKey });
}

describe('service client', () => {
  test('token source fetches once under concurrency', async () => {
    const { fake, service } = await secretWorld();
    const source = service.tokenSource(RESOURCE_URI, 'read');
    await Promise.all(Array.from({ length: 40 }, () => source.token()));
    expect(fake.requests).toHaveLength(1);
    expect(Object.fromEntries(fake.requests[0]?.form ?? [])).toMatchObject({
      grant_type: 'client_credentials',
      resource: RESOURCE_URI,
      scope: 'read',
    });
  });

  test('token source renews sixty seconds before expiry', async () => {
    const { fake, service } = await secretWorld();
    const source = service.tokenSource(RESOURCE_URI);
    fake.setTokenLifetime(50);
    for (let attempt = 0; attempt < 3; attempt++) {
      await source.token();
    }
    expect(fake.requests).toHaveLength(3);
    fake.setTokenLifetime(600);
    const before = fake.requests.length;
    for (let attempt = 0; attempt < 3; attempt++) {
      await source.token();
    }
    expect(fake.requests.length - before).toBe(1);
  });

  test('token source recovers after a failed fetch', async () => {
    const { breakTokenEndpoint, fake, service } = await secretWorld();
    const source = service.tokenSource(RESOURCE_URI);
    breakTokenEndpoint(true);
    await expect(source.token()).rejects.toThrow('connection reset');
    breakTokenEndpoint(false);
    await expect(source.token()).resolves.toMatchObject({ tokenType: 'bearer' });
    expect(fake.requests).toHaveLength(1);
  });

  test('private key authentication uses a fresh assertion every request', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
    const { fake, service } = await newServiceWorld(privateKey(pair.privateKey, 'k1'), {
      id: 'svc',
      publicKey: pair.publicKey,
    });
    for (let attempt = 0; attempt < 3; attempt++) {
      await service.exchange('subject-token', RESOURCE_URI, 'read');
    }
    const identifiers = fake.requests.map((request) => request.assertionId);
    expect(identifiers).toHaveLength(3);
    expect(identifiers.every((identifier) => identifier !== undefined && identifier !== '')).toBe(
      true,
    );
    expect(new Set(identifiers).size).toBe(3);
  });

  test('exchange sends standard parameters and returns delegated token', async () => {
    const { fake, service } = await secretWorld();
    const token = await service.exchange('user-access-token', RESOURCE_URI, 'read', 'write');
    expect(Object.fromEntries(fake.requests[0]?.form ?? [])).toMatchObject({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: 'user-access-token',
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      resource: RESOURCE_URI,
      scope: 'read write',
    });
    expect(token.accessToken).toBeTruthy();
    expect(token.tokenType).toBe('bearer');
  });

  test('token endpoint failures become OAuth errors', async () => {
    const { service } = await newServiceWorld(clientSecret('wrong'), {
      id: 'svc',
      secret: 's3cret',
    });
    await expect(service.tokenSource(RESOURCE_URI).token()).rejects.toMatchObject({
      code: 'invalid_client',
      status: 401,
    });
  });

  test('service requires complete configuration', async () => {
    const { fake } = await secretWorld();
    const issuer = await fake.connect();
    expect(() => issuer.service({ clientId: '', auth: clientSecret('s') })).toThrow(IsisError);
    expect(() =>
      issuer.service({ clientId: 'svc', auth: undefined as unknown as ClientAuth }),
    ).toThrow(IsisError);
  });

  test('token endpoint retries once with the demanded DPoP nonce', async () => {
    const { fake, service } = await dpopWorld();
    fake.requireDPoPNonce('token-nonce');
    const token = await service.tokenSource(RESOURCE_URI).token();
    const requests = fake.requests;
    expect(requests).toHaveLength(2);
    expect(requests[0]?.dpop?.nonce).toBeUndefined();
    expect(requests[1]?.dpop?.nonce).toBe('token-nonce');
    expect(requests[1]?.dpop?.method).toBe('POST');
    expect(token.tokenType).toBe('dpop');
  });

  test('fetch sends a DPoP proof bound to the token and retries on nonce demand', async () => {
    const { fake, service, serveResource } = await dpopWorld();
    const proofs: DPoPProof[] = [];
    const authorizations: string[] = [];
    serveResource(async (request) => {
      const proof = await proofOf(request);
      proofs.push(proof);
      authorizations.push(request.headers.get('authorization') ?? '');
      if (proof.nonce !== 'resource-nonce') {
        return new Response(null, {
          status: 401,
          headers: {
            'dpop-nonce': 'resource-nonce',
            'www-authenticate': 'DPoP error="use_dpop_nonce", algs="ES256"',
          },
        });
      }
      return new Response(null, { status: 204 });
    });
    const reply = await service.fetch(RESOURCE_URI, 'read')(`https://${RESOURCE_HOST}/things?x=1`, {
      method: 'POST',
      body: 'payload',
    });
    expect(reply.status).toBe(204);
    expect(proofs).toHaveLength(2);
    const tokenProof = fake.requests[0]?.dpop;
    const accessToken = (authorizations[0] ?? '').replace(/^DPoP /, '');
    expect(authorizations.every((value) => value.startsWith('DPoP '))).toBe(true);
    for (const proof of proofs) {
      expect(proof.accessTokenHash).toBe(await accessTokenHash(accessToken));
      expect(proof.method).toBe('POST');
      expect(proof.url).toBe(`https://${RESOURCE_HOST}/things`);
      expect(proof.thumbprint).toBe(tokenProof?.thumbprint);
    }
    expect(proofs[0]?.id).not.toBe(proofs[1]?.id);
  });

  test('fetch does not retry non-replayable bodies', async () => {
    const { service, serveResource } = await dpopWorld();
    let attempts = 0;
    serveResource(() => {
      attempts++;
      return new Response(null, {
        status: 401,
        headers: { 'dpop-nonce': 'n', 'www-authenticate': 'DPoP error="use_dpop_nonce"' },
      });
    });
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('streamed'));
        controller.close();
      },
    });
    const reply = await service.fetch(RESOURCE_URI)(`https://${RESOURCE_HOST}/things`, {
      method: 'POST',
      body,
    });
    expect(reply.status).toBe(401);
    expect(attempts).toBe(1);
  });

  test('fetch sends a bearer token and hands challenges back to the caller', async () => {
    const { service, serveResource } = await secretWorld();
    let seen: Request | undefined;
    serveResource((request) => {
      seen = request;
      return new Response('nope', {
        status: 401,
        headers: { 'www-authenticate': 'Bearer error="invalid_token"' },
      });
    });
    const reply = await service.fetch(RESOURCE_URI, 'read')(`https://${RESOURCE_HOST}/things`);
    expect(reply.status).toBe(401);
    expect(await reply.text()).toBe('nope');
    expect(seen?.headers.get('authorization')).toMatch(/^Bearer ey/);
    expect(seen?.headers.has('dpop')).toBe(false);
  });

  test('fetch accepts a Request and keeps its body and headers', async () => {
    const { service, serveResource } = await secretWorld();
    let echoed = '';
    let contentType = '';
    serveResource(async (request) => {
      echoed = await request.text();
      contentType = request.headers.get('content-type') ?? '';
      return new Response(null, { status: 204 });
    });
    const request = new Request(`https://${RESOURCE_HOST}/things`, {
      method: 'PUT',
      headers: { 'content-type': 'text/plain' },
      body: 'from a request',
    });
    expect((await service.fetch(RESOURCE_URI)(request)).status).toBe(204);
    expect(echoed).toBe('from a request');
    expect(contentType).toBe('text/plain');
  });
});
