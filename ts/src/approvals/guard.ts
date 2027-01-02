/** Durable, asynchronous app-side approval lifecycle. */
import {
  actionApprovalDigest,
  approvalLive,
  approvalPollDisposition,
  framedApprovalDigest,
} from './digest.js';
import { approvalBindingParts, canonicalUUID } from './model.js';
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
} from './model.js';

/** Identifies one registered, versioned effect and its durable dependencies. */
export interface ApprovalGuardOptions {
  readonly actionType: string;
  readonly version: string;
  readonly store: ApprovalStore;
  readonly issuer: ApprovalTransport;
  readonly now?: () => number;
}

type Effect = (execution: ApprovalExecution, args: Uint8Array) => Promise<ApprovalEffectResult>;
const text = new TextEncoder();

function sameBinding(a: ApprovalBinding, b: ApprovalBinding): boolean {
  const rhs = approvalBindingParts(b);
  return approvalBindingParts(a).every((part, index) => part === rhs[index]);
}

function displayValid(value: string): boolean {
  return !/[\uD800-\uDFFF]/u.test(value) && value.length !== 0 && Array.from(value).length <= 1000;
}

/** An effect starts only after the winning durable compare-and-swap. */
export class ApprovalGuard {
  readonly #options: ApprovalGuardOptions;
  readonly #effect: Effect;

  constructor(options: ApprovalGuardOptions, effect: Effect) {
    if (!options.issuer.proofKeyId) throw new Error('isis approvals: proof key is required');
    this.#options = options;
    this.#effect = effect;
  }

  /** Persists the frozen intent before creating or recovering its issuer approval. */
  async request(intent: ApprovalIntent, evidence: string): Promise<ApprovalOutcome> {
    const parts = approvalBindingParts(intent.initiator);
    if (
      !parts.every((part) => part.length > 0 && part.length <= 2048) ||
      !canonicalUUID.test(intent.operationId) ||
      !evidence ||
      !displayValid(intent.what) ||
      !displayValid(intent.why)
    ) {
      throw new Error('isis approvals: invalid intent');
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
      [...parts, this.#options.actionType, intent.operationId].map((part) => text.encode(part)),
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
      status: 'pending',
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
      throw new Error('isis approvals: operation conflict');
    }
    if (record.stage !== 'draft') return this.#view(record);
    const sentAt = this.#now();
    const ack = await this.#options.issuer.request(record, evidence);
    if (
      !canonicalUUID.test(ack.authRequestId) ||
      !boundedSeconds(ack.expiresIn, 1) ||
      !boundedSeconds(ack.interval, 5)
    ) {
      throw new Error('isis approvals: invalid acknowledgment');
    }
    return this.#save(record, {
      ...record,
      stage: 'waiting',
      authRequestId: ack.authRequestId,
      approvalExpiryMs: sentAt + ack.expiresIn * 1000,
      pollInterval: ack.interval,
      pollAfterMs: this.#now() + ack.interval * 1000,
    });
  }

  /** Observes an intent only for its original grant. This never runs the effect. */
  async outcome(requestId: string, initiator: ApprovalBinding): Promise<ApprovalOutcome> {
    const record = await this.#read(requestId);
    if (!sameBinding(initiator, record.intent.initiator))
      throw new Error('isis approvals: request unavailable');
    return this.#view(record);
  }

  /** Advances one due transition. Issued and ready records should be stepped immediately. */
  async step(requestId: string): Promise<ApprovalOutcome> {
    const record = await this.#read(requestId);
    if (record.proofKeyId !== this.#options.issuer.proofKeyId)
      throw new Error('isis approvals: proof key changed');
    switch (record.stage) {
      case 'waiting':
        return this.#poll(record);
      case 'issued':
        return this.#consume(record);
      case 'ready':
        return this.#start(record);
      default:
        return this.#view(record);
    }
  }

  /** Records an unknown outcome only after the app has fenced and stopped the worker of this revision. */
  async recoverLost(requestId: string, revision: number): Promise<ApprovalOutcome> {
    const record = await this.#read(requestId);
    if (
      record.revision !== revision ||
      (record.stage !== 'polling' && record.stage !== 'started')
    ) {
      throw new Error('isis approvals: request unavailable');
    }
    return this.#finish(record, 'unknown');
  }

  async #poll(record: ApprovalRecord): Promise<ApprovalOutcome> {
    if (!approvalLive(record.approvalExpiryMs, this.#now())) return this.#finish(record, 'expired');
    if (this.#now() < (record.pollAfterMs ?? 0)) return this.#view(record);
    const claimed = await this.#claim(record, 'polling');
    if (!claimed) return this.#view(await this.#read(record.requestId));
    let response: Awaited<ReturnType<ApprovalTransport['poll']>>;
    try {
      response = await this.#options.issuer.poll(claimed);
    } catch {
      return this.#finish(claimed, 'unknown');
    }
    if ('consumeToken' in response) {
      return response.consumeToken
        ? this.#save(claimed, { ...claimed, stage: 'issued', consumeToken: response.consumeToken })
        : this.#finish(claimed, 'unknown');
    }
    const [status, interval] = approvalPollDisposition(response.code, claimed.pollInterval ?? 5);
    return status === 'pending'
      ? this.#save(claimed, {
          ...claimed,
          stage: 'waiting',
          pollInterval: interval,
          pollAfterMs: this.#now() + interval * 1000,
        })
      : this.#finish(claimed, status);
  }

  async #consume(record: ApprovalRecord): Promise<ApprovalOutcome> {
    if (!approvalLive(record.approvalExpiryMs, this.#now())) return this.#finish(record, 'expired');
    const execution = await this.#options.issuer.consume(record);
    if (!canonicalUUID.test(execution.id) || !Number.isSafeInteger(execution.expiresAtMs)) {
      throw new Error('isis approvals: invalid execution');
    }
    return this.#save(record, {
      ...record,
      stage: 'ready',
      consumeToken: undefined,
      executionId: execution.id,
      executionExpiryMs: execution.expiresAtMs,
    });
  }

  async #start(record: ApprovalRecord): Promise<ApprovalOutcome> {
    if (!approvalLive(record.executionExpiryMs, this.#now()))
      return this.#finish(record, 'expired');
    const digest = await actionApprovalDigest(
      record.actionType,
      record.actionVersion,
      record.intent.arguments,
    );
    if (
      digest !== record.digest ||
      record.executionId === undefined ||
      record.executionExpiryMs === undefined
    ) {
      throw new Error('isis approvals: invalid frozen action');
    }
    const claimed = await this.#claim(record, 'started');
    if (!claimed) return this.#view(await this.#read(record.requestId));
    if (!approvalLive(record.executionExpiryMs, this.#now()))
      return this.#finish(claimed, 'expired');
    let result: ApprovalEffectResult;
    try {
      result = await this.#effect(
        { id: record.executionId, expiresAtMs: record.executionExpiryMs },
        record.intent.arguments.slice(),
      );
    } catch {
      return this.#finish(claimed, 'unknown');
    }
    return this.#finish(claimed, result.status, result.value);
  }

  #now(): number {
    return this.#options.now?.() ?? Date.now();
  }

  #owns(record: ApprovalRecord): boolean {
    return (
      record.actionType === this.#options.actionType &&
      record.actionVersion === this.#options.version
    );
  }

  async #read(requestId: string): Promise<ApprovalRecord> {
    const record = await this.#options.store.read(requestId);
    if (!record || !this.#owns(record)) throw new Error('isis approvals: request unavailable');
    return record;
  }

  async #claim(
    record: ApprovalRecord,
    stage: 'started' | 'polling',
  ): Promise<ApprovalRecord | undefined> {
    const next = { ...record, stage, revision: record.revision + 1 };
    return (await this.#options.store.compareAndSwap(record.revision, next)) ? next : undefined;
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
    status: ApprovalStatus,
    result?: Uint8Array,
  ): Promise<ApprovalOutcome> {
    return this.#save(record, {
      ...record,
      stage: 'finished',
      status,
      consumeToken: undefined,
      result: result?.slice(),
    });
  }

  #view(record: ApprovalRecord): ApprovalOutcome {
    const approvalPending =
      record.stage === 'waiting' || record.stage === 'polling' || record.stage === 'issued';
    return {
      requestId: record.requestId,
      stage: record.stage,
      status: record.status,
      value: record.result?.slice(),
      expiresAtMs: approvalPending ? record.approvalExpiryMs : undefined,
      retryAfterSeconds: approvalPending
        ? Math.max(0, Math.ceil(((record.pollAfterMs ?? this.#now()) - this.#now()) / 1000))
        : undefined,
    };
  }
}

function boundedSeconds(value: number, minimum: number): boolean {
  return Number.isInteger(value) && value >= minimum && value <= 300;
}
