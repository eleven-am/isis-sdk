import { ReplayUnavailableError } from './errors.js';

const MAX_ENTRIES = 65_536;

export interface ReplayStore {
  remember(key: string, expiresAt: Date): Promise<boolean>;
}

export class ReplayCache {
  readonly #expiries = new Map<string, number>();
  readonly #capacity: number;
  #earliestExpiryMs: number | undefined;

  constructor(capacity: number = MAX_ENTRIES) {
    this.#capacity = capacity;
  }

  remember(key: string, expiresAtMs: number, nowMs: number): boolean {
    this.#dropExpiredHead(nowMs);
    const known = this.#expiries.get(key);
    if (known !== undefined && known > nowMs) {
      return false;
    }
    this.#expiries.delete(key);
    if (this.#expiries.size >= this.#capacity) {
      this.#sweep(nowMs);
    }
    if (this.#expiries.size >= this.#capacity) {
      throw new Error('the replay cache is full');
    }
    this.#expiries.set(key, expiresAtMs);
    if (this.#earliestExpiryMs !== undefined && expiresAtMs < this.#earliestExpiryMs) {
      this.#earliestExpiryMs = expiresAtMs;
    }
    return true;
  }

  #dropExpiredHead(nowMs: number): void {
    for (const [key, expiresAtMs] of this.#expiries) {
      if (expiresAtMs > nowMs) {
        return;
      }
      this.#expiries.delete(key);
    }
  }

  #sweep(nowMs: number): void {
    if (this.#earliestExpiryMs !== undefined && nowMs < this.#earliestExpiryMs) {
      return;
    }
    let earliest: number | undefined;
    for (const [key, expiresAtMs] of this.#expiries) {
      if (expiresAtMs <= nowMs) {
        this.#expiries.delete(key);
      } else if (earliest === undefined || expiresAtMs < earliest) {
        earliest = expiresAtMs;
      }
    }
    this.#earliestExpiryMs = earliest;
  }
}

export function clockedReplayStore(cache: ReplayCache, now: () => Date): ReplayStore {
  return {
    remember: (key, expiresAt) =>
      Promise.resolve().then(() => cache.remember(key, expiresAt.getTime(), now().getTime())),
  };
}

export const processReplays = new ReplayCache();

/**
 * Records key in store until expiresAt and returns false when it was already recorded. A store that
 * cannot record fails with `ReplayUnavailableError`, so the caller refuses the request.
 */
export async function rememberOnce(
  store: ReplayStore,
  key: string,
  expiresAt: Date,
): Promise<boolean> {
  try {
    return await store.remember(key, expiresAt);
  } catch (failure) {
    throw new ReplayUnavailableError(failure instanceof Error ? failure.message : String(failure), {
      cause: failure,
    });
  }
}
