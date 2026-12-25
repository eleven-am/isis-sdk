import { describe, expect, test } from 'vitest';
import { CrossOriginError, IsisError, UntrustedSourceError } from '../src/index.js';
import type { Caller, GateOptions } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

async function world() {
  const fake = await FakeIssuer.create();
  return { fake, issuer: await fake.connect() };
}

function withOrigin(request: Request, origin: string): Request {
  const headers = new Headers(request.headers);
  headers.set('origin', origin);
  return new Request(request.url, { headers });
}

const handler = () => new Response(null, { status: 204 });

describe('gate trusted proxies', () => {
  test('accept only listed peers', async () => {
    const { fake, issuer } = await world();
    const gate = issuer.gate(ORIGIN, { trustedProxies: ['10.0.0.0/8', 'fd00::/8'] });
    const assertion = await fake.assertionFor(ORIGIN, userCaller());
    const peers: Record<string, boolean> = {
      '10.1.2.3': true,
      '10.1.2.3:4000': true,
      '[fd00::1]:4000': true,
      'fd00::1': true,
      '::ffff:10.1.2.3': true,
      '[::ffff:10.1.2.3]:4000': true,
      'fd00::1%eth0': true,
      '[fd00::1%eth0]:4000': true,
      '192.168.1.1:4000': false,
      'fe80::1%eth0': false,
      '::1': false,
      garbage: false,
      '': false,
    };
    for (const [peer, accepted] of Object.entries(peers)) {
      const outcome = gate.verify(
        gateRequest(accepted ? await fake.assertionFor(ORIGIN, userCaller()) : assertion),
        peer,
      );
      if (accepted) {
        await expect(outcome, peer).resolves.toMatchObject({ subject: 'user-1' });
      } else {
        await expect(outcome, peer).rejects.toBeInstanceOf(UntrustedSourceError);
      }
    }
    await expect(gate.verify(gateRequest(assertion))).rejects.toBeInstanceOf(UntrustedSourceError);
  });

  test('ignore forwarded-for headers', async () => {
    const { fake, issuer } = await world();
    const gate = issuer.gate(ORIGIN, { trustedProxies: ['10.0.0.0/8'] });
    const headers = new Headers({
      'x-isis-assertion': await fake.assertionFor(ORIGIN, userCaller()),
      'x-forwarded-for': '10.0.0.5',
      forwarded: 'for=10.0.0.5',
    });
    await expect(gate.verify(headers, '192.168.1.1')).rejects.toBeInstanceOf(UntrustedSourceError);
  });

  test('check the peer before the assertion', async () => {
    const { issuer } = await world();
    const gate = issuer.gate(ORIGIN, { trustedProxies: ['10.0.0.0/8'] });
    await expect(gate.verify(gateRequest(''), '192.168.1.1')).rejects.toBeInstanceOf(
      UntrustedSourceError,
    );
    await expect(gate.verify(gateRequest(''), '10.0.0.1')).rejects.toMatchObject({
      name: 'NoCredentialError',
    });
  });

  test('protect answers 403 for an untrusted peer and runs the handler for a trusted one', async () => {
    const { fake, issuer } = await world();
    const gate = issuer.gate(ORIGIN, { trustedProxies: ['10.0.0.0/8'] });
    const request = gateRequest(await fake.assertionFor(ORIGIN, userCaller()));
    expect((await gate.protect(handler, () => '192.168.1.1')(request)).status).toBe(403);
    expect((await gate.protect(handler, () => '10.0.0.7')(request)).status).toBe(204);
  });
});

describe('gate session origins', () => {
  const service: Caller = {
    subject: 'svc-1',
    kind: 'service',
    credential: 'oauth',
    scopes: [],
    groups: [],
    groupsStated: false,
    service: { slug: 'reports' },
    claims: {},
  };

  test('refuse only cross-origin session callers, with no caller returned', async () => {
    const { fake, issuer } = await world();
    const gate = issuer.gate(ORIGIN, { sessionOrigins: ['https://app.example.com/', 'null'] });
    const cases: [string, Caller, string | undefined, boolean][] = [
      ['no origin header', userCaller(), undefined, false],
      ['allowed origin', userCaller(), 'HTTPS://app.example.com:443', false],
      ['listed null origin', userCaller(), 'null', false],
      ['other origin', userCaller(), 'https://evil.example', true],
      ['other port', userCaller(), 'https://app.example.com:8443', true],
      ['other origin from a bearer caller', service, 'https://evil.example', false],
    ];
    for (const [name, caller, origin, refused] of cases) {
      const base = gateRequest(await fake.assertionFor(ORIGIN, caller));
      const outcome = gate.verify(origin === undefined ? base : withOrigin(base, origin));
      if (refused) {
        await expect(outcome, name).rejects.toBeInstanceOf(CrossOriginError);
      } else {
        await expect(outcome, name).resolves.toBeDefined();
      }
    }
    const unlisted = issuer.gate(ORIGIN, { sessionOrigins: [ORIGIN] });
    const request = withOrigin(gateRequest(await fake.assertionFor(ORIGIN, userCaller())), 'null');
    await expect(unlisted.verify(request)).rejects.toBeInstanceOf(CrossOriginError);
  });

  test('protect answers 403 for a cross-origin session', async () => {
    const { fake, issuer } = await world();
    const gate = issuer.gate(ORIGIN, { sessionOrigins: [ORIGIN] });
    const request = withOrigin(
      gateRequest(await fake.assertionFor(ORIGIN, userCaller())),
      'https://evil.example',
    );
    const response = await gate.protect(handler)(request);
    expect(response.status).toBe(403);
  });
});

describe('gate options', () => {
  test('reject invalid configuration', async () => {
    const { issuer } = await world();
    const rejected: GateOptions[] = [
      { trustedProxies: [] },
      { trustedProxies: ['10.0.0.0'] },
      { trustedProxies: ['10.0.0.0/33'] },
      { trustedProxies: ['not-an-address/8'] },
      { trustedProxies: ['::ffff:10.0.0.0/104'] },
      { sessionOrigins: [] },
      { sessionOrigins: ['https://a.example/x'] },
      { sessionOrigins: ['https://a.example?x=1'] },
      { sessionOrigins: ['https://a.example#x'] },
      { sessionOrigins: ['ftp://a.example'] },
      { sessionOrigins: ['a.example'] },
    ];
    for (const options of rejected) {
      expect(() => issuer.gate(ORIGIN, options), JSON.stringify(options)).toThrow(IsisError);
    }
  });
});
