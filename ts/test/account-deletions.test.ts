import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import { clientSecret, OAuthError } from '../src/index.js';
import type { ServiceConfig } from '../src/index.js';
import type { FetchLike } from '../src/index.js';
import { accessTokenHash, FakeIssuer, proofOf } from '../src/testing/index.js';
import { ManualClock } from './appworld.js';
import { closeServers } from './servers.js';

const FEED_PATH = '/api/account-deletions';
const SUBJECT = '0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a51';

interface DeletionsVector {
  readonly pages: readonly { readonly after: number; readonly body: unknown }[];
  readonly follow: {
    readonly from: number;
    readonly handled: readonly number[];
    readonly cursor: number;
  };
}

interface FeedAnswer {
  readonly status: number;
  readonly body?: string;
  readonly challenge?: string;
  readonly contentType?: string;
}

const vector = JSON.parse(
  readFileSync(
    join(import.meta.dirname, '..', '..', 'spec', 'vectors', 'v1', 'account_deletions.json'),
    'utf8',
  ),
) as DeletionsVector;

function vectorAnswer(after: number): FeedAnswer {
  const page = vector.pages.find((candidate) => candidate.after === after);
  if (page === undefined) {
    throw new Error(`the vector has no page after ${after}`);
  }
  return { status: 200, body: JSON.stringify(page.body) };
}

async function feedWorld(
  answer: (after: number) => FeedAnswer,
  extra: Partial<ServiceConfig> = {},
  now?: () => Date,
) {
  const fake = await FakeIssuer.create();
  fake.registerClient({ id: 'svc', secret: 's3cret' });
  const requests: Request[] = [];
  const routed: FetchLike = (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname !== FEED_PATH) {
      return fake.fetch(request.url, init);
    }
    requests.push(request);
    const reply = answer(Number(url.searchParams.get('after')));
    return Promise.resolve(
      new Response(reply.body ?? '', {
        status: reply.status,
        headers: {
          'content-type': reply.contentType ?? 'application/json',
          ...(reply.challenge === undefined ? {} : { 'www-authenticate': reply.challenge }),
        },
      }),
    );
  };
  const issuer = await fake.connect({ fetch: routed, ...(now === undefined ? {} : { now }) });
  return {
    fake,
    requests,
    issuer,
    service: issuer.service({ clientId: 'svc', auth: clientSecret('s3cret'), ...extra }),
  };
}

afterEach(closeServers);

describe('account deletions feed', () => {
  test('following the vector handles every deletion in order', async () => {
    const { service } = await feedWorld(vectorAnswer);
    const handled: number[] = [];
    const cursor = await service.handleDeletedAccounts(vector.follow.from, (deletion) => {
      handled.push(deletion.seq);
    });
    expect(handled).toEqual(vector.follow.handled);
    expect(cursor).toBe(vector.follow.cursor);
  });

  test('a page decodes its records and reuses one token', async () => {
    const { fake, requests, issuer, service } = await feedWorld(vectorAnswer);
    const page = await service.deletedAccounts(2);
    await service.deletedAccounts(3);
    expect(page.next).toBe(3);
    expect(page.deletions[0]).toEqual({
      seq: 3,
      subject: '0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a53',
      deletedAt: new Date('2026-12-02T08:30:00.123Z'),
    });
    const url = new URL(requests[0]?.url ?? '');
    expect([url.searchParams.get('after'), url.searchParams.get('limit')]).toEqual(['2', '100']);
    expect(requests[0]?.headers.get('authorization')).toMatch(/^Bearer /);
    expect(fake.requests).toHaveLength(1);
    const form = Object.fromEntries(fake.requests[0]?.form ?? []);
    expect(form).toMatchObject({
      resource: `${issuer.url}/mcp`,
      scope: 'isis.account_deletions',
    });
  });

  const record = (seq: string, subject: string, at: string) =>
    `{"seq":${seq},"subject":"${subject}","deleted_at":"${at}"}`;
  const good = record('1', SUBJECT, '2026-12-01T10:00:00Z');
  const breaks: Record<string, string> = {
    'not json': 'nope',
    'deletions missing': '{"next":0}',
    'deletions null': '{"deletions":null,"next":0}',
    'next missing': '{"deletions":[]}',
    'seq missing': `{"deletions":[{"subject":"${SUBJECT}","deleted_at":"2026-12-01T10:00:00Z"}],"next":1}`,
    'subject missing': '{"deletions":[{"seq":1,"deleted_at":"2026-12-01T10:00:00Z"}],"next":1}',
    'deleted_at missing': `{"deletions":[{"seq":1,"subject":"${SUBJECT}"}],"next":1}`,
    'seq not past after': `{"deletions":[${record('0', SUBJECT, '2026-12-01T10:00:00Z')}],"next":0}`,
    'seq repeated': `{"deletions":[${good},${good}],"next":1}`,
    'seq decreasing': `{"deletions":[${record('2', SUBJECT, '2026-12-01T10:00:00Z')},${good}],"next":1}`,
    'seq fractional': `{"deletions":[${record('1.5', SUBJECT, '2026-12-01T10:00:00Z')}],"next":1}`,
    'seq beyond the safe integers': `{"deletions":[${record('9007199254740993', SUBJECT, '2026-12-01T10:00:00Z')}],"next":9007199254740993}`,
    'next not the last seq': `{"deletions":[${good}],"next":5}`,
    'next moved on an empty page': '{"deletions":[],"next":4}',
    'time not RFC 3339': `{"deletions":[${record('1', SUBJECT, '2026-12-01 10:00:00')}],"next":1}`,
    'time on a day the month lacks': `{"deletions":[${record('1', SUBJECT, '2026-02-30T10:00:00Z')}],"next":1}`,
    'subject empty': `{"deletions":[${record('1', '', '2026-12-01T10:00:00Z')}],"next":1}`,
  };
  test.each(Object.entries(breaks))('refuses a response where %s', async (_name, body) => {
    const { service } = await feedWorld(() => ({ status: 200, body }));
    const failure = await service.deletedAccounts(0).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(OAuthError);
    expect(failure).toMatchObject({ code: 'invalid_response', status: 200 });
  });

  test.each([
    [
      'missing scope',
      403,
      'Bearer error="insufficient_scope", scope="isis.account_deletions"',
      '',
      'insufficient_scope',
    ],
    ['bad token', 401, 'Bearer error="invalid_token"', '', 'invalid_token'],
    ['bad request', 400, undefined, '{"error":"invalid_request"}', 'invalid_request'],
    ['empty error code', 400, undefined, '{"error":""}', 'invalid_response'],
    ['unauthorized without a challenge or a body', 401, undefined, '', 'invalid_response'],
    ['server error as plain text', 500, undefined, 'upstream down', 'invalid_response'],
  ])(
    'maps a refusal for a %s to its code and status',
    async (_name, status, challenge, body, code) => {
      const { service } = await feedWorld(() => ({
        status,
        body,
        ...(challenge === undefined ? {} : { challenge }),
      }));
      const failure = await service.deletedAccounts(0).catch((error: unknown) => error);
      expect(failure).toMatchObject({ code, status });
    },
  );

  test('a failing handler rejects and returns no cursor', async () => {
    const { service } = await feedWorld(vectorAnswer);
    const handled: number[] = [];
    const outcome = service.handleDeletedAccounts(0, (deletion) => {
      handled.push(deletion.seq);
      if (deletion.seq === 2) {
        throw new Error('store unavailable');
      }
    });
    await expect(outcome).rejects.toThrow('store unavailable');
    expect(handled).toEqual([1, 2]);
  });

  test('a failing page rejects and returns no cursor', async () => {
    const { service } = await feedWorld((after) =>
      after === 0 ? vectorAnswer(0) : { status: 500 },
    );
    await expect(service.handleDeletedAccounts(0, () => undefined)).rejects.toBeInstanceOf(
      OAuthError,
    );
  });

  test('refuses a cursor that is not a non-negative safe integer', async () => {
    const { service } = await feedWorld(vectorAnswer);
    for (const cursor of [-1, 1.5, Number.NaN, 2 ** 53]) {
      await expect(service.deletedAccounts(cursor)).rejects.toThrow('cursor');
    }
  });

  test('reads a time with a numeric offset and a lowercase separator', async () => {
    const body = `{"deletions":[${record('1', 'person-1', '2026-12-01T12:00:00+02:00')},${record('2', 'person-2', '2026-12-01t10:00:00z')}],"next":2}`;
    const { service } = await feedWorld(() => ({ status: 200, body }));
    const page = await service.deletedAccounts(0);
    expect(page.deletions.map((deletion) => deletion.deletedAt.toISOString())).toEqual([
      '2026-12-01T10:00:00.000Z',
      '2026-12-01T10:00:00.000Z',
    ]);
    expect(page.deletions[0]?.subject).toBe('person-1');
  });

  test('refuses a 200 that is not JSON', async () => {
    const { service } = await feedWorld(() => ({
      status: 200,
      body: '{"deletions":[],"next":0}',
      contentType: 'text/html',
    }));
    await expect(service.deletedAccounts(0)).rejects.toMatchObject({ code: 'invalid_response' });
  });

  test('refuses a response over the size limit', async () => {
    const body = `{"deletions":[],"next":0,"padding":"${'x'.repeat(1 << 20)}"}`;
    const { service } = await feedWorld(() => ({ status: 200, body }));
    await expect(service.deletedAccounts(0)).rejects.toMatchObject({ code: 'invalid_response' });
  });

  test('sends a DPoP proof bound to the token', async () => {
    const dpopKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
    const { requests, service } = await feedWorld(vectorAnswer, { dpopKey });
    await service.deletedAccounts(0);
    const authorization = requests[0]?.headers.get('authorization') ?? '';
    expect(authorization).toMatch(/^DPoP /);
    const proof = await proofOf(requests[0] as Request);
    expect(proof.method).toBe('GET');
    expect(proof.url).toBe(`${new URL(requests[0]?.url ?? '').origin}${FEED_PATH}`);
    expect(proof.accessTokenHash).toBe(await accessTokenHash(authorization.slice('DPoP '.length)));
  });

  test('renews the token after it expires', async () => {
    const clock = new ManualClock();
    const { fake, service } = await feedWorld(vectorAnswer, {}, clock.now);
    await service.deletedAccounts(0);
    await service.deletedAccounts(0);
    expect(fake.requests).toHaveLength(1);
    clock.advance(2 * 60 * 60 * 1000);
    await service.deletedAccounts(0);
    expect(fake.requests).toHaveLength(2);
  });
});
