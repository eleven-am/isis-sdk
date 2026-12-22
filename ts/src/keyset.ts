import {
  compactVerify,
  createLocalJWKSet,
  decodeProtectedHeader,
  errors as joseErrors,
} from 'jose';
import type { FlattenedJWSInput, JSONWebKeySet, JWSHeaderParameters } from 'jose';
import { InvalidTokenError, KeysUnavailableError } from './errors.js';
import type { FetchLike } from './transport.js';

export const DEFAULT_KEY_MAX_AGE_MS = 5 * 60_000;
export const DEFAULT_KEY_REFETCH_INTERVAL_MS = 30_000;
export const DEFAULT_KEY_EXPIRY_MS = 10 * 60_000;

class KeySnapshot {
  readonly fetchedAt = performance.now();
  readonly #keys: ReturnType<typeof createLocalJWKSet>;
  readonly #keyCount: number;

  constructor(
    jwks: JSONWebKeySet,
    readonly version: number,
  ) {
    this.#keys = createLocalJWKSet(jwks);
    this.#keyCount = jwks.keys.length;
  }

  isFresh(maxAgeMs: number): boolean {
    return performance.now() - this.fetchedAt < maxAgeMs;
  }

  async verify(token: string, algorithms: readonly string[]): Promise<Uint8Array> {
    try {
      this.#requireKeyId(token);
      return (await compactVerify(token, this.#select, { algorithms: [...algorithms] })).payload;
    } catch (failure) {
      if (failure instanceof joseErrors.JWKSMultipleMatchingKeys) {
        return this.#verifyAmongCandidates(token, algorithms, failure);
      }
      throw classify(failure);
    }
  }

  readonly #select = (header: JWSHeaderParameters, token: FlattenedJWSInput) =>
    this.#keys(
      typeof header.kid === 'string' && header.kid !== '' ? header : { ...header, kid: undefined },
      token,
    );

  #requireKeyId(token: string): void {
    const { kid } = decodeProtectedHeader(token);
    if ((typeof kid !== 'string' || kid === '') && this.#keyCount !== 1) {
      throw new InvalidTokenError(
        'unknown_kid',
        'the token names no key and the key set holds several',
      );
    }
  }

  async #verifyAmongCandidates(
    token: string,
    algorithms: readonly string[],
    candidates: joseErrors.JWKSMultipleMatchingKeys,
  ): Promise<Uint8Array> {
    for await (const key of candidates) {
      try {
        return (await compactVerify(token, key, { algorithms: [...algorithms] })).payload;
      } catch {
        continue;
      }
    }
    throw new InvalidTokenError('bad_signature', 'no published key verifies the signature');
  }
}

function classify(failure: unknown): Error {
  if (failure instanceof joseErrors.JWKSNoMatchingKey) {
    return new InvalidTokenError('unknown_kid', 'no published key matches the key id', {
      cause: failure,
    });
  }
  if (failure instanceof joseErrors.JWSSignatureVerificationFailed) {
    return new InvalidTokenError('bad_signature', 'no published key verifies the signature', {
      cause: failure,
    });
  }
  if (failure instanceof joseErrors.JOSEAlgNotAllowed) {
    return new InvalidTokenError('disallowed_alg', undefined, { cause: failure });
  }
  if (failure instanceof joseErrors.JOSEError) {
    return new InvalidTokenError('malformed', failure.message, { cause: failure });
  }
  return failure as Error;
}

interface FetchOutcome {
  readonly snapshot: KeySnapshot | undefined;
  readonly failure: KeysUnavailableError | undefined;
}

export interface KeySetSettings {
  readonly uri: string;
  readonly transport: FetchLike;
  readonly maxAgeMs: number;
  readonly expiryMs: number;
  readonly refetchIntervalMs: number;
}

export class KeySet {
  readonly #settings: KeySetSettings;
  #snapshot: KeySnapshot | undefined;
  #attemptedAt: number | undefined;
  #lastFailure: KeysUnavailableError | undefined;
  #inflight: Promise<FetchOutcome> | undefined;

  constructor(settings: KeySetSettings) {
    this.#settings = settings;
  }

  async ready(): Promise<void> {
    await this.#held();
  }

  async verify(token: string, algorithms: readonly string[]): Promise<Uint8Array> {
    const known = await this.#held();
    try {
      return await known.verify(token, algorithms);
    } catch (failure) {
      if (!isKeyMiss(failure)) {
        throw failure;
      }
      const refetched = await this.#refetch(known);
      if (refetched.version === known.version) {
        throw failure;
      }
      return refetched.verify(token, algorithms);
    }
  }

  async #held(): Promise<KeySnapshot> {
    const current = this.#snapshot;
    if (current?.isFresh(this.#settings.maxAgeMs)) {
      return current;
    }
    const outcome = await this.#fetch(current?.version ?? 0);
    if (outcome.snapshot === undefined) {
      throw outcome.failure ?? new KeysUnavailableError('no key set has been fetched');
    }
    if (!outcome.snapshot.isFresh(this.#settings.expiryMs)) {
      throw outcome.failure ?? new KeysUnavailableError('the held key set has expired');
    }
    return outcome.snapshot;
  }

  async #refetch(known: KeySnapshot): Promise<KeySnapshot> {
    const outcome = await this.#fetch(known.version);
    if (outcome.failure !== undefined) {
      throw outcome.failure;
    }
    return outcome.snapshot ?? known;
  }

  async #fetch(observedVersion: number): Promise<FetchOutcome> {
    const current = this.#snapshot;
    if ((current?.version ?? 0) !== observedVersion) {
      return { snapshot: current, failure: undefined };
    }
    if (this.#inflight !== undefined) {
      return this.#inflight;
    }
    if (!this.#mayAttempt()) {
      return { snapshot: current, failure: this.#lastFailure };
    }
    this.#attemptedAt = performance.now();
    this.#inflight = this.#download();
    return this.#inflight;
  }

  #mayAttempt(): boolean {
    return (
      this.#attemptedAt === undefined ||
      performance.now() - this.#attemptedAt >= this.#settings.refetchIntervalMs
    );
  }

  async #download(): Promise<FetchOutcome> {
    try {
      const jwks = await this.#read();
      this.#snapshot = new KeySnapshot(jwks, (this.#snapshot?.version ?? 0) + 1);
      this.#lastFailure = undefined;
    } catch (failure) {
      this.#lastFailure =
        failure instanceof KeysUnavailableError
          ? failure
          : new KeysUnavailableError(describe(failure), { cause: failure });
    } finally {
      this.#inflight = undefined;
    }
    return { snapshot: this.#snapshot, failure: this.#lastFailure };
  }

  async #read(): Promise<JSONWebKeySet> {
    const response = await this.#settings.transport(this.#settings.uri, {
      headers: { accept: 'application/json' },
      redirect: 'manual',
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new KeysUnavailableError(`key set endpoint answered ${response.status}`);
    }
    const published = (await response.json()) as Partial<JSONWebKeySet> | null;
    if (!Array.isArray(published?.keys) || published.keys.length === 0) {
      throw new KeysUnavailableError('key set is empty or unreadable');
    }
    return { keys: published.keys };
  }
}

function isKeyMiss(failure: unknown): boolean {
  return (
    failure instanceof InvalidTokenError &&
    (failure.reason === 'unknown_kid' || failure.reason === 'bad_signature')
  );
}

function describe(failure: unknown): string {
  return failure instanceof Error ? failure.message : String(failure);
}
