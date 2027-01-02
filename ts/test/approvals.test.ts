import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { ApprovalGuard, actionApprovalDigest } from '../src/index.js';
import type {
  ApprovalBinding,
  ApprovalRecord,
  ApprovalStore,
  ApprovalTransport,
} from '../src/index.js';
import { approvalLive, approvalPollDisposition } from '../src/approvals/digest.js';

const vectors = JSON.parse(
  readFileSync(new URL('../../spec/vectors/v1/approval_guard.json', import.meta.url), 'utf8'),
) as {
  digests: { action: string; version: string; arguments: string; digest: string }[];
  deadlines: { now_ms: number; deadline_ms: number; live: boolean }[];
  poll: { response: string; interval: number; next_interval: number; status: string }[];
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
    expect(approvalPollDisposition(vector.response, vector.interval)).toEqual([
      vector.status,
      vector.next_interval,
    ]);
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
    return Promise.resolve(record);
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
    poll: () => Promise.resolve({ consumeToken: 'synthetic-only' }),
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
  expect((await guard.step(first.requestId)).stage).toBe('issued');
  expect((await guard.step(first.requestId)).stage).toBe('ready');
  const restarted = new ApprovalGuard(options, effect);
  await Promise.all([guard.step(first.requestId), restarted.step(first.requestId)]);
  expect(effect).toHaveBeenCalledOnce();
  expect(await restarted.outcome(first.requestId, initiator)).toMatchObject({
    status: 'completed',
  });
});
