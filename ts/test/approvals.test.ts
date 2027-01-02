import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import {
  ApprovalGuard,
  ApprovalIssuerError,
  ApprovalOwnerRequired,
  ApprovalUnavailable,
  actionApprovalDigest,
} from '../src/index.js';
import type {
  ApprovalBinding,
  ApprovalEffectResult,
  ApprovalExecution,
  ApprovalRecord,
  ApprovalStore,
  ApprovalTransport,
} from '../src/index.js';
import { runApprovalStoreTests } from '../src/testing/index.js';
import { approvalLive, approvalPollDisposition } from '../src/approvals/digest.js';

const vectors = JSON.parse(
  readFileSync(new URL('../../spec/vectors/v1/approval_guard.json', import.meta.url), 'utf8'),
) as {
  digests: { action: string; version: string; arguments: string; digest: string }[];
  pending_outcomes: Record<'ready' | 'started', { phase: string; has_expires_at: boolean }>;
  deadlines: { now_ms: number; deadline_ms: number; live: boolean }[];
  poll: {
    response: string;
    interval: number;
    next_interval: number;
    status: string;
    retry_after_seconds?: number;
    next_delay_seconds?: number;
  }[];
  consume: { response: string; http_status: number; status: string }[];
};

const bytes = (value: string) => new TextEncoder().encode(value);

describe('Approval Guard vectors', () => {
  it.each(vectors.digests)('matches portable action digest $action/$version', async (vector) => {
    expect(await actionApprovalDigest(vector.action, vector.version, bytes(vector.arguments))).toBe(
      vector.digest,
    );
  });

  it.each(vectors.deadlines)('holds the exclusive deadline at $now_ms', (vector) => {
    expect(approvalLive(vector.deadline_ms, vector.now_ms)).toBe(vector.live);
  });

  it.each(vectors.poll)('handles CIBA disposition $response', (vector) => {
    expect(approvalPollDisposition(vector.response, vector.interval)).toEqual({
      status: vector.status,
      intervalSeconds: vector.next_interval,
    });
  });
});

class LocalStore implements ApprovalStore {
  readonly #rows = new Map<string, ApprovalRecord>();

  create(record: ApprovalRecord): Promise<ApprovalRecord> {
    const current = [...this.#rows.values()].find(
      (row) => row.operationKey === record.operationKey,
    );
    if (current) return Promise.resolve(structuredClone(current));
    this.#rows.set(record.requestId, structuredClone(record));
    return Promise.resolve(structuredClone(record));
  }

  read(id: string): Promise<ApprovalRecord | undefined> {
    return Promise.resolve(structuredClone(this.#rows.get(id)));
  }

  compareAndSwap(revision: number, next: ApprovalRecord): Promise<boolean> {
    if (this.#rows.get(next.requestId)?.revision !== revision) return Promise.resolve(false);
    this.#rows.set(next.requestId, structuredClone(next));
    return Promise.resolve(true);
  }
}

it('runs the exported conformance suite against the local store', () =>
  runApprovalStoreTests(() => new LocalStore()));

const initiator: ApprovalBinding = {
  issuer: 'https://issuer.example.test',
  resourceClientId: 'test-resource',
  ownerId: 'test-person',
  assistantId: 'test-assistant',
  grantId: 'test-grant',
};

it('deduplicates requests, resumes a consumed intent and starts an effect at most once', async () => {
  const operationId = 'c0d3a443-515c-4c64-bc97-40adb02c1044';
  const intent = {
    initiator,
    operationId,
    arguments: bytes('shopping'),
    what: 'Open Shopping',
    why: 'Read one receipt',
  };
  const store = new LocalStore();
  let time = 2_000;
  const request = vi.fn(() =>
    Promise.resolve({
      authRequestId: 'd0d3a443-515c-4c64-bc97-40adb02c1044',
      expiresIn: 300,
      interval: 5,
    }),
  );
  const issuer: ApprovalTransport = {
    proofKeyId: 'test-key',
    request,
    poll: () => Promise.resolve({ consumeToken: 'synthetic-only', method: 'passkey' }),
    consume: () =>
      Promise.resolve({
        id: 'e0d3a443-515c-4c64-bc97-40adb02c1044',
        expiresAtMs: 302_000,
      }),
  };
  const effect = vi.fn(() => Promise.resolve({ status: 'completed' } as const));
  const options = { store, issuer, actionType: 'profile.open', version: '1', now: () => time };
  const guard = new ApprovalGuard(options, effect);
  const first = await guard.request(intent, 'synthetic-proof');
  const second = await guard.request(intent, 'synthetic-proof-retry');
  expect(second.requestId).toBe(first.requestId);
  expect(request).toHaveBeenCalledOnce();
  await expect(
    guard.request({ ...intent, arguments: bytes('other') }, 'synthetic-proof'),
  ).rejects.toThrow('conflict');
  await expect(
    guard.outcome(first.requestId, { ...initiator, grantId: 'different-grant' }),
  ).rejects.toThrow('unavailable');
  expect((await guard.outcome(first.requestId, initiator)).status).toBe('pending');
  expect(effect).not.toHaveBeenCalled();
  time += 5_000;
  await guard.step(first.requestId);
  expect((await store.read(first.requestId))?.stage).toBe('issued');
  await guard.step(first.requestId);
  expect((await store.read(first.requestId))?.stage).toBe('ready');
  const restarted = new ApprovalGuard(options, effect);
  await Promise.all([guard.step(first.requestId), restarted.step(first.requestId)]);
  expect(effect).toHaveBeenCalledOnce();
  expect(await restarted.outcome(first.requestId, initiator)).toMatchObject({
    status: 'completed',
  });
});

const operation = 'a0d3a443-515c-4c64-bc97-40adb02c1044';
const authRequestId = 'b0d3a443-515c-4c64-bc97-40adb02c1044';
const execution = { id: 'c0d3a443-515c-4c64-bc97-40adb02c1044', expiresAtMs: 301000 };

function scenario(overrides: Partial<ApprovalTransport> = {}) {
  const store = new LocalStore();
  const clock = { now: 1000 };
  const effect = vi.fn<
    (
      execution: ApprovalExecution,
      args: Uint8Array,
      signal?: AbortSignal,
    ) => Promise<ApprovalEffectResult>
  >(() => Promise.resolve({ status: 'completed' }));
  const guard = new ApprovalGuard(
    {
      actionType: 'profile.open',
      version: '1',
      store,
      now: () => clock.now,
      issuer: {
        proofKeyId: 'fixture-key',
        request: () => Promise.resolve({ authRequestId, expiresIn: 300, interval: 5 }),
        poll: () => Promise.resolve({ consumeToken: 'fixture', method: 'passkey' }),
        consume: () => Promise.resolve(execution),
        ...overrides,
      },
    },
    effect,
  );
  const intent = {
    initiator,
    operationId: operation,
    what: 'Open Shopping',
    why: 'Read one receipt',
    arguments: bytes('shopping'),
  };
  return {
    guard,
    store,
    clock,
    effect,
    intent,
    begin: async () => {
      const pending = await guard.request(intent, 'fixture-evidence');
      clock.now += 5000;
      return pending.requestId;
    },
  };
}

it.each(vectors.consume)('classifies consume refusal $response', async (vector) => {
  const { guard, begin, effect } = scenario({
    consume: () => Promise.reject(new ApprovalIssuerError(vector.response, vector.http_status)),
  });
  const id = await begin();
  await guard.step(id);
  if (vector.status === 'pending')
    await expect(guard.step(id)).rejects.toBeInstanceOf(ApprovalIssuerError);
  else await guard.step(id);
  expect((await guard.outcome(id, initiator)).status).toBe(vector.status);
  expect(effect).not.toHaveBeenCalled();
});

it.each([
  { code: 'access_denied', status: 'refused' },
  { code: 'expired_token', status: 'expired' },
  { code: 'invalid_grant', status: 'unknown' },
])('finishes a $code poll as $status', async ({ code, status }) => {
  const { guard, begin, effect } = scenario({ poll: () => Promise.resolve({ code }) });
  expect((await guard.step(await begin())).status).toBe(status);
  expect(effect).not.toHaveBeenCalled();
});

it.each([
  { code: 'slow_down', interval: 10, retry: 0, delay: 10 },
  ...vectors.poll.flatMap((vector) =>
    vector.next_delay_seconds === undefined
      ? []
      : [
          {
            code: vector.response,
            interval: vector.next_interval,
            retry: vector.retry_after_seconds ?? 0,
            delay: vector.next_delay_seconds,
          },
        ],
  ),
])('keeps waiting and stores the $code backoff', async ({ code, interval, retry, delay }) => {
  const { guard, store, clock, begin } = scenario({
    poll: () => Promise.resolve({ code, retryAfterSeconds: retry }),
  });
  const id = await begin();
  expect(await guard.step(id)).toMatchObject({ status: 'pending', retryAfterSeconds: delay });
  expect(await store.read(id)).toMatchObject({
    stage: 'waiting',
    pollIntervalSeconds: interval,
    pollAfterMs: clock.now + delay * 1000,
  });
});

it.each([301000, 301001])('refuses to start at %s', async (now) => {
  const { guard, begin, clock, effect } = scenario();
  const id = await begin();
  await guard.step(id);
  expect(await guard.step(id)).toMatchObject({
    status: 'pending',
    expiresAtMs: execution.expiresAtMs,
    retryAfterSeconds: 5,
  });
  clock.now = now;
  expect(await guard.step(id)).toMatchObject({ status: 'expired' });
  expect(effect).not.toHaveBeenCalled();
});

it('rechecks the deadline after winning the start claim', async () => {
  const { guard, store, begin, clock, effect } = scenario();
  const id = await begin();
  await guard.step(id);
  await guard.step(id);
  const save = store.compareAndSwap.bind(store);
  vi.spyOn(store, 'compareAndSwap').mockImplementation(async (revision, row) => {
    const won = await save(revision, row);
    if (won && row.stage === 'started') clock.now = execution.expiresAtMs;
    return won;
  });
  expect(await guard.step(id)).toMatchObject({ status: 'expired' });
  expect(effect).not.toHaveBeenCalled();
});

it('publishes the running phase and records completion after the start deadline', async () => {
  const { guard, begin, clock, effect } = scenario();
  const id = await begin();
  await guard.step(id);
  const ready = await guard.step(id);
  expect(ready.phase).toBe(vectors.pending_outcomes.ready.phase);
  expect(ready.expiresAtMs !== undefined).toBe(vectors.pending_outcomes.ready.has_expires_at);
  effect.mockImplementation(async (current) => {
    await Promise.resolve();
    clock.now = current.expiresAtMs + 1;
    const running = await guard.outcome(id, initiator);
    expect(running).toMatchObject({
      status: 'pending',
      phase: vectors.pending_outcomes.started.phase,
      retryAfterSeconds: 5,
    });
    expect(running.expiresAtMs !== undefined).toBe(vectors.pending_outcomes.started.has_expires_at);
    return { status: 'completed' };
  });
  expect(await guard.step(id)).toMatchObject({ status: 'completed' });
  expect(await guard.outcome(id, initiator)).toMatchObject({ status: 'completed' });
});

it('forwards worker shutdown to an admitted callback', async () => {
  const { guard, begin, effect } = scenario();
  const id = await begin();
  await guard.step(id);
  await guard.step(id);
  const worker = new AbortController();
  let notify: () => void = () => undefined;
  const entered = new Promise<void>((resolve) => {
    notify = resolve;
  });
  effect.mockImplementation((_execution, _args, signal) => {
    notify();
    return new Promise((_resolve, reject) => {
      signal?.addEventListener(
        'abort',
        () => {
          reject(new Error('worker stopped'));
        },
        { once: true },
      );
    });
  });
  const result = guard.step(id, worker.signal);
  await entered;
  expect(effect.mock.calls[0]?.[2]).toBe(worker.signal);
  worker.abort();
  await expect(result).rejects.toThrow('worker stopped');
});

it('lets the effect classify a shutdown that arrives during its start claim', async () => {
  const { guard, store, begin, effect } = scenario();
  const id = await begin();
  await guard.step(id);
  await guard.step(id);
  const worker = new AbortController();
  const save = store.compareAndSwap.bind(store);
  vi.spyOn(store, 'compareAndSwap').mockImplementation(async (revision, row) => {
    const won = await save(revision, row);
    if (won && row.stage === 'started') worker.abort();
    return won;
  });
  effect.mockImplementation((_execution, _args, signal) => {
    expect(signal?.aborted).toBe(true);
    return Promise.resolve({ status: 'failed_before_side_effect' });
  });
  expect(await guard.step(id, worker.signal)).toMatchObject({
    status: 'failed_before_side_effect',
  });
  expect(effect).toHaveBeenCalledOnce();
});

it('reports a lost poll cause and persists unknown', async () => {
  const cause = new TypeError('synthetic response loss');
  const { guard, begin } = scenario({ poll: () => Promise.reject(cause) });
  const id = await begin();
  await expect(guard.step(id)).rejects.toBe(cause);
  expect(await guard.outcome(id, initiator)).toMatchObject({ status: 'unknown' });
});

it('retries consume for the same operation and preserves the recovered execution', async () => {
  const seen: string[] = [];
  const { guard, store, begin } = scenario({
    consume: (row) => {
      seen.push(row.intent.operationId);
      return seen.length === 1
        ? Promise.reject(new TypeError('synthetic response loss'))
        : Promise.resolve(execution);
    },
  });
  const id = await begin();
  await guard.step(id);
  await expect(guard.step(id)).rejects.toThrow('synthetic response loss');
  await guard.step(id);
  expect(seen).toEqual([operation, operation]);
  expect(await store.read(id)).toMatchObject({ stage: 'ready', execution });
});

it('recovers a fenced poll from only its current revision', async () => {
  const { guard, begin, store, effect } = scenario();
  const id = await begin();
  const row = await store.read(id);
  if (row?.stage !== 'waiting') throw new Error('test must have a waiting row');
  await store.compareAndSwap(row.revision, {
    ...row,
    revision: row.revision + 1,
    stage: 'polling',
  });
  await expect(guard.recoverLost(id, row.revision)).rejects.toBeInstanceOf(ApprovalUnavailable);
  expect(await guard.recoverLost(id, row.revision + 1)).toMatchObject({ status: 'unknown' });
  expect(effect).not.toHaveBeenCalled();
});

it('returns unavailable for a missing ID and owner required for absent evidence', async () => {
  const { guard, intent } = scenario();
  await expect(guard.outcome('missing', initiator)).rejects.toBeInstanceOf(ApprovalUnavailable);
  await expect(guard.request(intent, '')).rejects.toBeInstanceOf(ApprovalOwnerRequired);
});

it('finishes an invalid effect result as unknown', async () => {
  const { guard, begin, effect } = scenario();
  const malformed = JSON.parse('{"status":"pending"}') as Awaited<ReturnType<typeof effect>>;
  effect.mockResolvedValue(malformed);
  const id = await begin();
  await guard.step(id);
  await guard.step(id);
  await expect(guard.step(id)).rejects.toThrow('invalid effect result');
  expect(await guard.outcome(id, initiator)).toMatchObject({ status: 'unknown' });
});
