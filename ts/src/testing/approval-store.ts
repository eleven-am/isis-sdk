import { actionApprovalDigest } from '../approvals/digest.js';
import type { ApprovalRecord, ApprovalStore } from '../approvals/model.js';

function requireStore(condition: boolean, message: string): void {
  if (!condition) throw new Error(`approval store conformance: ${message}`);
}

function wholeRecord(record: ApprovalRecord | undefined): string | undefined {
  return JSON.stringify(record, (_key, value: unknown) => {
    if (value instanceof Uint8Array) return Array.from(value);
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return value;
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, (value as Record<string, unknown>)[key]]),
    );
  });
}

/** Checks a fresh approval store inside an app's preferred test runner. */
export async function runApprovalStoreTests(
  newStore: () => ApprovalStore | Promise<ApprovalStore>,
): Promise<void> {
  const store = await newStore();
  const args = new TextEncoder().encode('fixture');
  const draft: ApprovalRecord = {
    requestId: '8a49ddeb-732f-4ecf-878d-c7e1d8185f86',
    operationKey: 'fixture-operation',
    revision: 0,
    stage: 'draft',
    actionType: 'profile.open',
    actionVersion: '1',
    digest: await actionApprovalDigest('profile.open', '1', args),
    proofKeyId: 'fixture-key',
    approvalExpiryMs: 1800000300000,
    intent: {
      initiator: {
        issuer: 'https://issuer.example.test',
        resourceClientId: 'client',
        ownerId: 'owner',
        assistantId: 'assistant',
        grantId: 'grant',
      },
      operationId: '60eeeeb1-d8e4-42c0-9204-dd06ccb45b85',
      arguments: args.slice(),
      what: 'Open profile',
      why: 'Read a receipt',
    },
  };
  const expectedDraft = wholeRecord(draft);
  const inserted = await store.create(draft);
  requireStore(wholeRecord(inserted) === expectedDraft, 'Create did not return the draft');
  draft.intent.arguments[0] = 0;
  requireStore(
    wholeRecord(await store.read(draft.requestId)) === expectedDraft,
    'Create retained its input',
  );
  inserted.intent.arguments[0] = 1;
  requireStore(
    wholeRecord(await store.read(draft.requestId)) === expectedDraft,
    'Create exposed its output',
  );

  const current: ApprovalRecord = {
    ...draft,
    intent: { ...draft.intent, arguments: args.slice() },
    stage: 'waiting',
    revision: 1,
    authRequestId: '475dd844-a8ca-4072-a407-e92b364fd6c1',
    pollAfterMs: draft.approvalExpiryMs - 60000,
    pollIntervalSeconds: 5,
  };
  const expectedCurrent = wholeRecord(current);
  requireStore(await store.compareAndSwap(0, current), 'matching revision did not commit');
  current.intent.arguments[0] = 0;
  requireStore(
    wholeRecord(await store.read(draft.requestId)) === expectedCurrent,
    'CAS retained its input',
  );

  const duplicateId = 'fbbae1db-b9cb-4144-8ab3-53f79ac80bad';
  const duplicate = await store.create({
    ...draft,
    requestId: duplicateId,
    intent: { ...draft.intent, arguments: args.slice() },
  });
  requireStore(
    wholeRecord(duplicate) === expectedCurrent,
    'Create did not return the committed same-key row',
  );
  duplicate.intent.arguments[0] = 1;
  const snapshot = await store.read(draft.requestId);
  requireStore(
    wholeRecord(snapshot) === expectedCurrent,
    'deduplicated Create exposed stored state',
  );
  if (snapshot) snapshot.intent.arguments[0] = 2;
  requireStore(
    wholeRecord(await store.read(draft.requestId)) === expectedCurrent,
    'Read exposed stored state',
  );

  requireStore(
    !(await store.compareAndSwap(0, {
      ...current,
      revision: 2,
      pollAfterMs: current.pollAfterMs + 1,
    })),
    'stale revision was accepted',
  );
  requireStore(
    wholeRecord(await store.read(draft.requestId)) === expectedCurrent,
    'stale CAS wrote',
  );
  requireStore((await store.read(duplicateId)) === undefined, 'missing request was returned');
}
