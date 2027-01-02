/** Durable, asynchronous app-side approval lifecycle. */
import {
  actionApprovalDigest,
  approvalLive,
  approvalPollDisposition,
  framedApprovalDigest,
  validActionVersion,
} from './digest.js';
import { approvalBase, approvalBindingParts, canonicalUUID, sameBinding } from './model.js';
import type {
  ApprovalBinding,
  ApprovalEffectResult,
  ApprovalExecution,
  ApprovalIntent,
  ApprovalOutcome,
  ApprovalRecord,
  ApprovalStatus,
  ApprovalStore,
  ApprovalTransport,
  PollState,
  IssuedState,
  ExecutionState,
} from './model.js';
import {
  ApprovalConflict,
  ApprovalInvalidState,
  ApprovalIssuerError,
  ApprovalOwnerRequired,
  ApprovalUnavailable,
  boundedSeconds,
  consumeDisposition,
  lifetimeSeconds,
  maxBindingBytes,
  maxDisplayCharacters,
  minLifetimeSeconds,
  pollSeconds,
} from './protocol.js';

/** Identifies one registered, versioned effect and its durable dependencies. */
export interface ApprovalGuardOptions {
  readonly actionType: string;
  readonly version: string;
  readonly store: ApprovalStore;
  readonly issuer: ApprovalTransport;
  readonly now?: () => number;
}

type Effect = (
  execution: ApprovalExecution,
  args: Uint8Array,
  signal?: AbortSignal,
) => Promise<ApprovalEffectResult>;
const text = new TextEncoder();

function displayValid(value: string): boolean {
  return (
    !/[\uD800-\uDFFF]/u.test(value) &&
    value.length !== 0 &&
    Array.from(value).length <= maxDisplayCharacters
  );
}

/** An effect starts only after the winning durable compare-and-swap. */
export class ApprovalGuard {
  readonly #options: ApprovalGuardOptions;
  readonly #effect: Effect;

  constructor(options: ApprovalGuardOptions, effect: Effect) {
    if (!options.issuer.proofKeyId || !validActionVersion(options.actionType, options.version)) {
      throw new ApprovalInvalidState('isis approvals: invalid action or proof key');
    }
    this.#options = options;
    this.#effect = effect;
  }

  /** Persists the frozen intent before creating or recovering its issuer approval. */
  async request(intent: ApprovalIntent, evidence: string): Promise<ApprovalOutcome> {
    if (!evidence) throw new ApprovalOwnerRequired('isis approvals: owner required');
    const parts = approvalBindingParts(intent.initiator);
    if (
      !parts.every((part) => {
        const size = text.encode(part).length;
        return size > 0 && size <= maxBindingBytes;
      }) ||
      !canonicalUUID.test(intent.operationId) ||
      !displayValid(intent.what) ||
      !displayValid(intent.why)
    ) {
      throw new ApprovalInvalidState('isis approvals: invalid intent');
    }
    const frozen = {
      ...intent,
      initiator: { ...intent.initiator },
      arguments: intent.arguments.slice(),
    };
    const digest = await actionApprovalDigest(
      this.#options.actionType,
      this.#options.version,
      frozen.arguments,
    );
    const operationKey = await framedApprovalDigest(
      'isis.approval.operation.v1\0',
      [...parts, this.#options.actionType, frozen.operationId].map((part) => text.encode(part)),
    );
    const proofKeyId = this.#options.issuer.proofKeyId;
    const record = await this.#options.store.create({
      requestId: crypto.randomUUID(),
      revision: 0,
      operationKey,
      actionType: this.#options.actionType,
      actionVersion: this.#options.version,
      digest,
      intent: frozen,
      proofKeyId,
      stage: 'draft',
      approvalExpiryMs: this.#now() + lifetimeSeconds * 1000,
    });
    if (
      record.operationKey !== operationKey ||
      record.digest !== digest ||
      record.proofKeyId !== proofKeyId ||
      !this.#owns(record) ||
      !sameBinding(record.intent.initiator, frozen.initiator) ||
      record.intent.what !== frozen.what ||
      record.intent.why !== frozen.why ||
      record.intent.preview !== frozen.preview
    ) {
      throw new ApprovalConflict('isis approvals: operation conflict');
    }
    if (record.stage !== 'draft') return this.#view(record);
    const sentAt = this.#now();
    const ack = await this.#options.issuer.request(record, evidence);
    if (
      !canonicalUUID.test(ack.authRequestId) ||
      !boundedSeconds(ack.expiresIn, minLifetimeSeconds) ||
      !boundedSeconds(ack.interval, pollSeconds)
    ) {
      throw new ApprovalInvalidState('isis approvals: invalid acknowledgment');
    }
    return this.#save(record, {
      ...record,
      stage: 'waiting',
      authRequestId: ack.authRequestId,
      approvalExpiryMs: sentAt + ack.expiresIn * 1000,
      pollIntervalSeconds: ack.interval,
      pollAfterMs: this.#now() + ack.interval * 1000,
    });
  }

  /** Collects without executing. Pass only the binding returned for the current verified Gate request. */
  async outcome(requestId: string, initiator: ApprovalBinding): Promise<ApprovalOutcome> {
    const record = await this.#read(requestId);
    if (!sameBinding(initiator, record.intent.initiator))
      throw new ApprovalUnavailable('isis approvals: request unavailable');
    return this.#view(record);
  }

  /** Advances one due transition and passes the worker's optional shutdown signal to the effect. */
  async step(requestId: string, signal?: AbortSignal): Promise<ApprovalOutcome> {
    signal?.throwIfAborted();
    const record = await this.#read(requestId);
    if (record.proofKeyId !== this.#options.issuer.proofKeyId)
      throw new ApprovalUnavailable('isis approvals: proof key changed');
    switch (record.stage) {
      case 'waiting':
        return this.#poll(record);
      case 'issued':
        return this.#consume(record);
      case 'ready':
        return this.#start(record, signal);
      case 'draft':
      case 'polling':
      case 'started':
      case 'finished':
        return this.#view(record);
    }
    throw new ApprovalInvalidState('isis approvals: unknown stage');
  }

  /** Records unknown only after the app has fenced and stopped the worker of this revision. */
  async recoverLost(requestId: string, revision: number): Promise<ApprovalOutcome> {
    const record = await this.#read(requestId);
    if (
      record.revision !== revision ||
      (record.stage !== 'polling' && record.stage !== 'started')
    ) {
      throw new ApprovalUnavailable('isis approvals: request unavailable');
    }
    return this.#finish(record, 'unknown');
  }

  async #poll(record: ApprovalRecord & PollState): Promise<ApprovalOutcome> {
    if (!approvalLive(record.approvalExpiryMs, this.#now())) return this.#finish(record, 'expired');
    if (this.#now() < record.pollAfterMs) return this.#view(record);
    const claimed = { ...record, stage: 'polling' as const, revision: record.revision + 1 };
    if (!(await this.#options.store.compareAndSwap(record.revision, claimed)))
      return this.#view(await this.#read(record.requestId));
    let response: Awaited<ReturnType<ApprovalTransport['poll']>>;
    try {
      response = await this.#options.issuer.poll(claimed);
    } catch (error) {
      await this.#finish(claimed, 'unknown');
      throw error;
    }
    if ('consumeToken' in response) {
      return response.consumeToken
        ? this.#save(claimed, {
            ...approvalBase(claimed),
            stage: 'issued',
            consumeToken: response.consumeToken,
          })
        : this.#finish(claimed, 'unknown');
    }
    const { status, intervalSeconds } = approvalPollDisposition(
      response.code,
      claimed.pollIntervalSeconds,
    );
    return status === 'pending'
      ? this.#save(claimed, {
          ...claimed,
          stage: 'waiting',
          pollIntervalSeconds: intervalSeconds,
          pollAfterMs:
            this.#now() + Math.max(intervalSeconds, response.retryAfterSeconds ?? 0) * 1000,
        })
      : this.#finish(claimed, status);
  }

  async #consume(record: ApprovalRecord & IssuedState): Promise<ApprovalOutcome> {
    if (!approvalLive(record.approvalExpiryMs, this.#now())) return this.#finish(record, 'expired');
    let execution: ApprovalExecution;
    try {
      execution = await this.#options.issuer.consume(record);
      if (!canonicalUUID.test(execution.id) || !Number.isSafeInteger(execution.expiresAtMs))
        throw new ApprovalInvalidState('isis approvals: invalid execution');
    } catch (error) {
      if (error instanceof ApprovalIssuerError && error.httpStatus < 500)
        return this.#finish(record, consumeDisposition(error.code));
      if (error instanceof ApprovalInvalidState) await this.#finish(record, 'unknown');
      throw error;
    }
    return this.#save(record, { ...approvalBase(record), stage: 'ready', execution });
  }

  async #start(
    record: ApprovalRecord & ExecutionState,
    signal?: AbortSignal,
  ): Promise<ApprovalOutcome> {
    const { execution } = record;
    if (!canonicalUUID.test(execution.id) || !Number.isSafeInteger(execution.expiresAtMs))
      throw new ApprovalInvalidState('isis approvals: invalid execution');
    if (!approvalLive(execution.expiresAtMs, this.#now())) return this.#finish(record, 'expired');
    const digest = await actionApprovalDigest(
      record.actionType,
      record.actionVersion,
      record.intent.arguments,
    );
    if (digest !== record.digest)
      throw new ApprovalInvalidState('isis approvals: invalid frozen action');
    const claimed = { ...record, stage: 'started' as const, revision: record.revision + 1 };
    if (!(await this.#options.store.compareAndSwap(record.revision, claimed)))
      return this.#view(await this.#read(record.requestId));
    if (!approvalLive(execution.expiresAtMs, this.#now())) return this.#finish(claimed, 'expired');
    let result: ApprovalEffectResult;
    try {
      signal?.throwIfAborted();
      result = await this.#effect(execution, record.intent.arguments.slice(), signal);
      if (!isEffectStatus(result.status))
        throw new ApprovalInvalidState('isis approvals: invalid effect result');
    } catch (error) {
      await this.#finish(claimed, 'unknown');
      throw error;
    }
    return this.#finish(claimed, result.status, result.value);
  }

  #now(): number {
    return this.#options.now?.() ?? this.#options.issuer.approvalNow?.() ?? Date.now();
  }

  #owns(record: ApprovalRecord): boolean {
    return (
      record.actionType === this.#options.actionType &&
      record.actionVersion === this.#options.version
    );
  }

  async #read(requestId: string): Promise<ApprovalRecord> {
    const record = await this.#options.store.read(requestId);
    if (!record || !this.#owns(record))
      throw new ApprovalUnavailable('isis approvals: request unavailable');
    return record;
  }

  async #save(previous: ApprovalRecord, next: ApprovalRecord): Promise<ApprovalOutcome> {
    const committed = await this.#options.store.compareAndSwap(previous.revision, {
      ...next,
      revision: previous.revision + 1,
    });
    return this.#view(committed ? next : await this.#read(previous.requestId));
  }

  #finish(
    record: ApprovalRecord,
    status: Exclude<ApprovalStatus, 'pending'>,
    result?: Uint8Array,
  ): Promise<ApprovalOutcome> {
    return this.#save(record, {
      ...approvalBase(record),
      stage: 'finished',
      terminalStatus: status,
      result: result?.slice(),
    });
  }

  #view(record: ApprovalRecord): ApprovalOutcome {
    if (record.stage === 'finished')
      return {
        requestId: record.requestId,
        status: record.terminalStatus,
        value: record.result?.slice(),
      };
    if (record.stage === 'started')
      return {
        requestId: record.requestId,
        status: 'pending',
        phase: 'executing',
        retryAfterSeconds: pollSeconds,
      };
    const expiry =
      record.stage === 'ready' ? record.execution.expiresAtMs : record.approvalExpiryMs;
    const retry =
      record.stage === 'waiting' || record.stage === 'polling'
        ? Math.ceil((record.pollAfterMs - this.#now()) / 1000)
        : pollSeconds;
    return {
      requestId: record.requestId,
      status: 'pending',
      phase: 'awaiting_decision',
      expiresAtMs: expiry,
      retryAfterSeconds: Math.max(pollSeconds, retry),
    };
  }
}

function isEffectStatus(value: unknown): boolean {
  return value === 'completed' || value === 'failed_before_side_effect';
}
