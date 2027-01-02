/** Durable records and portable boundaries of an approval guard. */

/** Agent-visible disposition. */
export type ApprovalStatus =
  'pending' | 'refused' | 'expired' | 'completed' | 'failed_before_side_effect' | 'unknown';
/** Internal durable phase. */
export type ApprovalStage =
  'draft' | 'waiting' | 'polling' | 'issued' | 'ready' | 'started' | 'finished';

/** Verified way the owner approved the request. */
export type ApprovalMethod = 'passkey' | 'totp' | 'email_code';

/** The exact original grant established by an admitted call. */
export interface ApprovalBinding {
  readonly issuer: string;
  readonly resourceClientId: string;
  readonly ownerId: string;
  readonly assistantId: string;
  readonly grantId: string;
}

/** Frozen arguments and display text. OAuth evidence is supplied separately and never stored here. */
export interface ApprovalIntent {
  readonly initiator: ApprovalBinding;
  readonly operationId: string;
  readonly arguments: Uint8Array;
  readonly what: string;
  readonly why: string;
  readonly preview?: string;
}

/** The app's protected durable record. Times ending in Ms are epoch milliseconds. */
interface ApprovalBase {
  readonly requestId: string;
  readonly operationKey: string;
  readonly revision: number;
  readonly actionType: string;
  readonly actionVersion: string;
  readonly digest: string;
  readonly intent: ApprovalIntent;
  readonly proofKeyId: string;
  readonly approvalExpiryMs: number;
}

type TerminalStatus = Exclude<ApprovalStatus, 'pending'>;

export type PollState = {
  readonly stage: 'waiting' | 'polling';
  readonly authRequestId: string;
  readonly pollAfterMs: number;
  readonly pollIntervalSeconds: number;
};

export type IssuedState = {
  readonly stage: 'issued';
  readonly consumeToken: string;
};

export type ExecutionState = {
  readonly stage: 'ready' | 'started';
  readonly execution: ApprovalExecution;
};

/** A durable record with data specific to its phase. */
export type ApprovalRecord = ApprovalBase &
  (
    | { readonly stage: 'draft' }
    | PollState
    | IssuedState
    | ExecutionState
    | {
        readonly stage: 'finished';
        readonly terminalStatus: TerminalStatus;
        readonly result?: Uint8Array;
      }
  );

/** Retains only the common intent fields when changing lifecycle phases. */
export function approvalBase(record: ApprovalRecord): ApprovalBase {
  return {
    requestId: record.requestId,
    operationKey: record.operationKey,
    revision: record.revision,
    actionType: record.actionType,
    actionVersion: record.actionVersion,
    digest: record.digest,
    intent: record.intent,
    proofKeyId: record.proofKeyId,
    approvalExpiryMs: record.approvalExpiryMs,
  };
}

/** The app owns durable, isolated snapshots and atomic insertion and revision comparisons. */
export interface ApprovalStore {
  create(draft: ApprovalRecord): Promise<ApprovalRecord>;
  read(requestId: string): Promise<ApprovalRecord | undefined>;
  compareAndSwap(expectedRevision: number, next: ApprovalRecord): Promise<boolean>;
}

/** Exact issuer-side consume fence and deadline. */
export interface ApprovalExecution {
  readonly id: string;
  readonly expiresAtMs: number;
}

/** CIBA operations use one persistent proof key and validate identity and binding before returning a grant. */
export interface ApprovalTransport {
  approvalNow?(): number;
  readonly proofKeyId: string;
  request(
    draft: ApprovalRecord,
    evidence: string,
  ): Promise<{ authRequestId: string; expiresIn: number; interval: number }>;
  poll(
    request: ApprovalRecord & PollState,
  ): Promise<
    { code: string; retryAfterSeconds?: number } | { consumeToken: string; method: ApprovalMethod }
  >;
  consume(request: ApprovalRecord & IssuedState): Promise<ApprovalExecution>;
}

/** App effect results with a stated execution disposition. */
export type ApprovalEffectResult =
  | { readonly status: 'completed'; readonly value?: Uint8Array }
  | { readonly status: 'failed_before_side_effect'; readonly value?: Uint8Array };

/** Pending action phase. Only a pre-start action has an expiry. */
export type ApprovalPhase = 'awaiting_start' | 'executing';

/** Read-only agent output. Approval artifacts are intentionally absent. */
export type ApprovalOutcome = { readonly requestId: string } & (
  | {
      readonly status: 'pending';
      readonly phase: 'awaiting_start';
      readonly expiresAtMs: number;
      readonly retryAfterSeconds: number;
      readonly value?: never;
    }
  | {
      readonly status: 'pending';
      readonly phase: 'executing';
      readonly expiresAtMs?: never;
      readonly retryAfterSeconds: number;
      readonly value?: never;
    }
  | {
      readonly status: TerminalStatus;
      readonly phase?: never;
      readonly expiresAtMs?: never;
      readonly retryAfterSeconds?: never;
      readonly value?: Uint8Array;
    }
);

/** Shape of an unadorned lowercase UUID. */
export const canonicalUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/** Orders the grant identity fields for comparison and digest framing. */
export function approvalBindingParts(binding: ApprovalBinding): readonly string[] {
  return [
    binding.issuer,
    binding.resourceClientId,
    binding.ownerId,
    binding.assistantId,
    binding.grantId,
  ];
}

/** Compares the exact original grant identities. */
export function sameBinding(a: ApprovalBinding, b: ApprovalBinding): boolean {
  const rhs = approvalBindingParts(b);
  return approvalBindingParts(a).every((part, index) => part === rhs[index]);
}
