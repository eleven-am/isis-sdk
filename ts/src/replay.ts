const MAX_ENTRIES = 65_536;

export class ReplayCache {
  readonly #expiries = new Map<string, number>();
  readonly #capacity: number;

  constructor(capacity: number = MAX_ENTRIES) {
    this.#capacity = capacity;
  }

  remember(key: string, expiresAtMs: number, nowMs: number): boolean {
    const known = this.#expiries.get(key);
    if (known !== undefined && known > nowMs) {
      return false;
    }
    this.#expiries.delete(key);
    if (this.#expiries.size >= this.#capacity) {
      this.#makeRoom(nowMs);
    }
    this.#expiries.set(key, expiresAtMs);
    return true;
  }

  #makeRoom(nowMs: number): void {
    for (const [key, expiresAtMs] of this.#expiries) {
      if (expiresAtMs <= nowMs) {
        this.#expiries.delete(key);
      }
    }
    if (this.#expiries.size >= this.#capacity) {
      const oldest = this.#expiries.keys().next();
      if (!oldest.done) {
        this.#expiries.delete(oldest.value);
      }
    }
  }
}

export const processReplays = new ReplayCache();
