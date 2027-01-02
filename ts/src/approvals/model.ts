/** Durable records and portable boundaries of an approval guard. */

export type ApprovalStatus =
  'pending' | 'refused' | 'expired' | 'completed' | 'failed_before_side_effect' | 'unknown';
export type ApprovalStage =
  'draft' | 'waiting' | 'polling' | 'issued' | 'ready' | 'started' | 'finished';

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
export interface ApprovalRecord {
  readonly requestId: string;
  readonly operationKey: string;
  readonly revision: number;
  readonly actionType: string;
  readonly actionVersion: string;
  readonly digest: string;
  readonly intent: ApprovalIntent;
  readonly proofKeyId: string;
  readonly stage: ApprovalStage;
  readonly status: ApprovalStatus;
  readonly authRequestId?: string;
  readonly consumeToken?: string;
  readonly executionId?: string;
  readonly approvalExpiryMs?: number;
  readonly pollAfterMs?: number;
  readonly pollInterval?: number;
  readonly executionExpiryMs?: number;
  readonly result?: Uint8Array;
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
  readonly proofKeyId: string;
  request(
    draft: ApprovalRecord,
    evidence: string,
  ): Promise<{ authRequestId: string; expiresIn: number; interval: number }>;
  poll(request: ApprovalRecord): Promise<{ code: string } | { consumeToken: string }>;
  consume(request: ApprovalRecord): Promise<ApprovalExecution>;
}

/** App effect results with a stated execution disposition. */
export type ApprovalEffectResult =
  | { readonly status: 'completed'; readonly value?: Uint8Array }
  | { readonly status: 'failed_before_side_effect'; readonly value?: Uint8Array };

/** Read-only agent output. Approval artifacts are intentionally absent. */
export interface ApprovalOutcome {
  readonly requestId: string;
  readonly status: ApprovalStatus;
  readonly stage: ApprovalStage;
  readonly expiresAtMs?: number;
  readonly retryAfterSeconds?: number;
  readonly value?: Uint8Array;
}

export const canonicalUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\s\S])/u;

export function approvalBindingParts(binding: ApprovalBinding): readonly string[] {
  return [
    binding.issuer,
    binding.resourceClientId,
    binding.ownerId,
    binding.assistantId,
    binding.grantId,
  ];
}
