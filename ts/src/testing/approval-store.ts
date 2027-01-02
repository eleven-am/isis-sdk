import { actionApprovalDigest } from '../approvals/digest.js';
import type { ApprovalRecord, ApprovalStore } from '../approvals/model.js';

function requireStore(condition: boolean, message: string): void {
  if (!condition) throw new Error(`approval store conformance: ${message}`);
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
  const inserted = await store.create(draft);
  requireStore(
    inserted.requestId === draft.requestId && inserted.stage === 'draft',
    'Create did not return the inserted draft',
  );
  inserted.intent.arguments[0] = 0;
  let stored = await store.read(draft.requestId);
  requireStore(stored?.intent.arguments[0] === args[0], 'Create exposed a stored snapshot');
  const current: ApprovalRecord = {
    ...draft,
    intent: { ...draft.intent, arguments: args.slice() },
    stage: 'waiting',
    revision: 1,
    authRequestId: '475dd844-a8ca-4072-a407-e92b364fd6c1',
    pollAfterMs: draft.approvalExpiryMs - 60000,
    pollIntervalSeconds: 5,
  };
  requireStore(await store.compareAndSwap(0, current), 'matching revision did not commit');

  const duplicateId = 'fbbae1db-b9cb-4144-8ab3-53f79ac80bad';
  const duplicate = await store.create({
    ...draft,
    requestId: duplicateId,
    intent: { ...draft.intent, arguments: args.slice() },
  });
  requireStore(
    duplicate.requestId === current.requestId &&
      duplicate.stage === 'waiting' &&
      duplicate.revision === current.revision &&
      duplicate.pollAfterMs === current.pollAfterMs,
    'Create did not return the already-committed same-key row',
  );
  duplicate.intent.arguments[0] = 0;
  stored = await store.read(draft.requestId);
  requireStore(stored?.intent.arguments[0] === args[0], 'deduplicated Create exposed stored state');
  if (stored) stored.intent.arguments[0] = 0;

  requireStore(
    !(await store.compareAndSwap(0, {
      ...current,
      revision: 2,
      pollAfterMs: current.pollAfterMs + 1,
    })),
    'stale revision was accepted',
  );
  stored = await store.read(draft.requestId);
  requireStore(
    stored?.stage === 'waiting' &&
      stored.revision === current.revision &&
      stored.pollAfterMs === current.pollAfterMs &&
      stored.intent.arguments[0] === args[0],
    'Read exposed stored state or a stale CAS changed it',
  );
  requireStore((await store.read(duplicateId)) === undefined, 'missing request was returned');
}
