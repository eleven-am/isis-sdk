import { generateKeyPair } from 'jose';
import { afterEach, describe, expect, test } from 'vitest';
import { proofThumbprint, FakeIssuer, signDPoPProof } from '../src/testing/index.js';
import {
  clientSecret,
  createIssuer,
  IntrospectionUnavailableError,
  InvalidTokenError,
  requireAnyScope,
  requireScope,
} from '../src/index.js';
import type { Resource } from '../src/index.js';
import type { FetchLike } from '../src/transport.js';
import {
  ANONYMOUS_CHALLENGE,
  bearerRequest,
  gateRequest,
  oauthCaller,
  omit,
  ORIGIN,
  RESOURCE_URI,
  userCaller,
  WANT_METADATA,
} from './helpers.js';
import { closeServers, countingSink, redirectingTo } from './servers.js';

async function newResource() {
  const fake = await FakeIssuer.create();
  const issuer = await fake.connect();
  return { fake, issuer, resource: issuer.resource({ uri: RESOURCE_URI }) };
}

function passthrough(): { handler: () => Response; called: () => boolean } {
  let called = false;
  return {
    handler: () => {
      called = true;
      return new Response(null, { status: 204 });
    },
    called: () => called,
  };
}

async function introspectingResource(
  respond: (fake: FakeIssuer, token: string) => Record<string, unknown>,
) {
  const fake = await FakeIssuer.create();
  fake.registerClient({ id: 'api', secret: 'api-secret' });
  fake.setIntrospection((token) => respond(fake, token));
  const issuer = await fake.connect();
  const resource = issuer.resource({
    uri: RESOURCE_URI,
    introspection: { clientId: 'api', auth: clientSecret('api-secret') },
  });
  return { fake, resource };
}

afterEach(closeServers);

describe('resource', () => {
  test('challenges anonymous requests with metadata', async () => {
    const { resource } = await newResource();
    const probe = passthrough();
    const response = await resource.protect(probe.handler)(bearerRequest(''));
    expect(response.status).toBe(401);
    expect(probe.called()).toBe(false);
    expect(response.headers.get('www-authenticate')).toBe(ANONYMOUS_CHALLENGE);
  });

  test('rejects invalid tokens with an invalid_token challenge', async () => {
    const { fake, resource } = await newResource();
    const tokens = {
      garbage: 'garbage',
      'wrong audience': await fake.accessToken({
        resource: 'https://other.example.com',
        caller: oauthCaller(),
      }),
      'assertion type': await fake.assertionFor(RESOURCE_URI, oauthCaller()),
    };
    for (const [name, token] of Object.entries(tokens)) {
      const probe = passthrough();
      const response = await resource.protect(probe.handler)(bearerRequest(token));
      expect(response.status, name).toBe(401);
      expect(response.headers.get('www-authenticate'), name).toBe(
        `Bearer error="invalid_token", ${WANT_METADATA}`,
      );
      expect(probe.called()).toBe(false);
    }
  });

  test('refuses a missing scope with insufficient_scope', async () => {
    const { fake, resource } = await newResource();
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const probe = passthrough();
    const response = await resource.protect(
      probe.handler,
      requireScope('read', 'admin'),
    )(bearerRequest(token));
    expect(response.status).toBe(403);
    expect(response.headers.get('www-authenticate')).toBe(
      `Bearer error="insufficient_scope", scope="read admin", ${WANT_METADATA}`,
    );
    expect(probe.called()).toBe(false);
  });

  test('admits a valid token and exposes the caller', async () => {
    const { fake, resource } = await newResource();
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    let seen;
    const response = await resource.protect((_request, caller) => {
      seen = caller;
      return new Response(null);
    }, requireScope('read'))(bearerRequest(token));
    expect(response.status).toBe(200);
    expect(seen).toMatchObject({
      subject: 'user-1',
      credential: 'oauth',
      clientId: 'mobile',
      actor: 'gateway',
      scopes: ['read'],
    });
    expect((seen as unknown as { tokenId?: string }).tokenId).toBeTruthy();
    expect((seen as unknown as { expiresAt?: Date }).expiresAt).toBeInstanceOf(Date);
  });

  test('admits a DPoP-bound token presented with a valid proof', async () => {
    const { fake, resource } = await newResource();
    const key = await generateKeyPair('ES256', { extractable: true });
    const token = await fake.accessToken({
      resource: RESOURCE_URI,
      caller: oauthCaller(),
      thumbprint: await proofThumbprint(key),
    });
    const url = `${RESOURCE_URI}/things`;
    const proof = await signDPoPProof({ key, method: 'GET', url, accessToken: token });
    const request = new Request(url, {
      headers: { authorization: `DPoP ${token}`, dpop: proof },
    });
    await expect(resource.verify(request)).resolves.toMatchObject({ subject: 'user-1' });
  });

  test('introspection runs on every request and inactive means unauthorized', async () => {
    let active = true;
    const { fake, resource } = await introspectingResource((issuer) =>
      active
        ? {
            active: true,
            iss: issuer.url,
            aud: [RESOURCE_URI],
            sub: 'user-1',
            client_id: 'mobile',
            scope: 'read narrowed',
            subject_type: 'user',
            groups: ['ops'],
          }
        : { active: false },
    );
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const caller = await resource.verify(bearerRequest(token));
    expect(caller.scopes).toContain('narrowed');
    expect(caller.groups[0]).toBe('ops');
    active = false;
    const probe = passthrough();
    const response = await resource.protect(probe.handler)(bearerRequest(token));
    expect(response.status).toBe(401);
    expect(probe.called()).toBe(false);
    expect(fake.requests.filter((request) => request.form.get('token') === token)).toHaveLength(2);
  });

  test('introspection outage is service unavailable', async () => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    const issuer = await fake.connect();
    const resource = issuer.resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('not-the-secret') },
    });
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const probe = passthrough();
    const response = await resource.protect(probe.handler)(bearerRequest(token));
    expect(response.status).toBe(503);
    expect(probe.called()).toBe(false);
    await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(
      IntrospectionUnavailableError,
    );
  });

  test('requires an absolute URI', async () => {
    const { issuer } = await newResource();
    expect(() => issuer.resource({ uri: 'api/v1' })).toThrow(/absolute/);
  });

  test('introspection needs the issuer to advertise an endpoint', async () => {
    const fake = await FakeIssuer.create();
    const withoutIntrospection = async (input: string | URL, init?: RequestInit) => {
      const response = await fake.fetch(input, init);
      if (!new URL(input).pathname.endsWith('openid-configuration')) {
        return response;
      }
      const document = (await response.json()) as Record<string, unknown>;
      return Response.json(omit(document, 'introspection_endpoint'));
    };
    const issuer = await fake.connect({ fetch: withoutIntrospection });
    expect(() =>
      issuer.resource({
        uri: RESOURCE_URI,
        introspection: { clientId: 'api', auth: clientSecret('s') },
      }),
    ).toThrow(/introspection_endpoint/);
  });

  test('access token without subject_type is malformed but without credential is oauth', async () => {
    const { fake, resource } = await newResource();
    const tokenWithout = (name: string) => {
      const claims = omit(
        {
          ...fake.standardClaims(RESOURCE_URI, 3600),
          sub: 'user-1',
          subject_type: 'user',
          credential: 'session',
          client_id: 'web',
        },
        name,
      );
      return fake.sign('at+jwt', claims);
    };
    await expect(
      resource.verify(bearerRequest(await tokenWithout('subject_type'))),
    ).rejects.toMatchObject({
      reason: 'malformed',
    });
    const caller = await resource.verify(bearerRequest(await tokenWithout('credential')));
    expect(caller.credential).toBe('oauth');
  });

  test('introspection without subject_type is malformed', async () => {
    const { fake, resource } = await introspectingResource((issuer) => ({
      active: true,
      iss: issuer.url,
      aud: [RESOURCE_URI],
      sub: 'user-1',
      client_id: 'mobile',
      scope: 'read',
    }));
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    await expect(resource.verify(bearerRequest(token))).rejects.toMatchObject({
      reason: 'malformed',
    });
  });

  test('introspection issuer mismatch is a wrong issuer', async () => {
    const { fake, resource } = await introspectingResource(() => ({
      active: true,
      iss: 'https://other.example',
      aud: [RESOURCE_URI],
      sub: 'user-1',
      subject_type: 'user',
    }));
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const failure = await resource.verify(bearerRequest(token)).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(InvalidTokenError);
    expect(failure).toMatchObject({ reason: 'wrong_iss' });
  });

  test('introspection audience mismatch is a wrong audience', async () => {
    const { fake, resource } = await introspectingResource((issuer) => ({
      active: true,
      iss: issuer.url,
      aud: ['https://elsewhere.example'],
      sub: 'user-1',
      subject_type: 'user',
    }));
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    await expect(resource.verify(bearerRequest(token))).rejects.toMatchObject({
      reason: 'wrong_aud',
    });
  });

  test('resource and gate normalise their address the same way', async () => {
    const { fake, issuer } = await newResource();
    const resource: Resource = issuer.resource({ uri: 'HTTPS://API.Example.com:443/v1' });
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    await expect(resource.verify(bearerRequest(token))).resolves.toBeDefined();
    expect(resource.uri).toBe(RESOURCE_URI);
    expect(resource.metadataUrl).toBe(
      'https://api.example.com/.well-known/oauth-protected-resource/v1',
    );
    const gate = issuer.gate('HTTPS://App.Example.com:443/');
    await expect(
      gate.verify(gateRequest(await fake.assertionFor(ORIGIN, userCaller()))),
    ).resolves.toBeDefined();
  });

  test('metadata url for a resource without a path has no suffix', async () => {
    const { issuer } = await newResource();
    expect(issuer.resource({ uri: 'https://api.example.com' }).metadataUrl).toBe(
      'https://api.example.com/.well-known/oauth-protected-resource',
    );
  });
});

describe('introspection redirects', () => {
  test('are not followed', async () => {
    const sink = await countingSink();
    const redirector = await redirectingTo(sink.url);
    const issuer = createIssuer(
      {
        issuer: redirector,
        jwksUri: `${redirector}/jwks`,
        introspectionEndpoint: `${redirector}/introspect`,
      },
      { allowInsecureRequests: true },
    );
    const resource = issuer.resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    await expect(resource.verify(bearerRequest('opaque-token'))).rejects.toBeInstanceOf(
      IntrospectionUnavailableError,
    );
    expect(sink.requests()).toBe(0);
  });
});

describe('requireAnyScope', () => {
  test('is met by one scope and an empty list is never met', () => {
    const requirement = requireAnyScope('read', 'admin');
    const caller = (scopes: string[]) => ({ ...userCaller(), scopes });
    expect(requirement.isMetBy(caller(['admin']))).toBe(true);
    expect(requirement.isMetBy(caller(['write']))).toBe(false);
    expect(requirement.isMetBy(caller([]))).toBe(false);
    expect(requireAnyScope().isMetBy(caller(['read']))).toBe(false);
  });

  test('refusal challenge names only the first scope', async () => {
    const { fake, resource } = await newResource();
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    const probe = passthrough();
    const refused = await resource.protect(
      probe.handler,
      requireAnyScope('billing', 'admin'),
    )(bearerRequest(token));
    expect(refused.status).toBe(403);
    expect(refused.headers.get('www-authenticate')).toBe(
      `Bearer error="insufficient_scope", scope="billing", ${WANT_METADATA}`,
    );
    expect(probe.called()).toBe(false);
    const admitted = await resource.protect(
      probe.handler,
      requireAnyScope('billing', 'read'),
    )(bearerRequest(token));
    expect(admitted.status).toBe(204);
  });
});

describe('inactive token memory', () => {
  const active = (issuer: FakeIssuer) => ({
    active: true,
    iss: issuer.url,
    aud: [RESOURCE_URI],
    sub: 'user-1',
    client_id: 'mobile',
    scope: 'read',
    subject_type: 'user',
  });

  function introspections(fake: FakeIssuer, token: string): number {
    return fake.requests.filter((request) => request.form.get('token') === token).length;
  }

  test('an inactive token is introspected once within thirty seconds and again after', async () => {
    let now = new Date();
    const fake = await FakeIssuer.create({ now: () => now });
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    fake.setIntrospection(() => ({ active: false }));
    const resource = (await fake.connect()).resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(InvalidTokenError);
    await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(InvalidTokenError);
    expect(introspections(fake, token)).toBe(1);
    now = new Date(now.getTime() + 31_000);
    await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(InvalidTokenError);
    expect(introspections(fake, token)).toBe(2);
  });

  test('an active token is introspected every time', async () => {
    const { fake, resource } = await introspectingResource(active);
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await resource.verify(bearerRequest(token));
    }
    expect(introspections(fake, token)).toBe(3);
  });

  test('an introspection failure is not remembered', async () => {
    const fake = await FakeIssuer.create();
    fake.registerClient({ id: 'api', secret: 'api-secret' });
    let failures = 0;
    const failing: FetchLike = (input, init) => {
      if (String(input).endsWith('/introspect')) {
        failures += 1;
        return Promise.resolve(new Response('down', { status: 503 }));
      }
      return fake.fetch(input, init);
    };
    const resource = (await fake.connect({ fetch: failing })).resource({
      uri: RESOURCE_URI,
      introspection: { clientId: 'api', auth: clientSecret('api-secret') },
    });
    const token = await fake.accessToken({ resource: RESOURCE_URI, caller: oauthCaller() });
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expect(resource.verify(bearerRequest(token))).rejects.toBeInstanceOf(
        IntrospectionUnavailableError,
      );
    }
    expect(failures).toBe(2);
  });
});
