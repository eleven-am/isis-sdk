import { EncryptJWT, jwtDecrypt } from 'jose';
import { IsisError, StateMismatchError } from './errors.js';

export const FLOW_COOKIE_NAME = '__Host-isis_flow';
export const FLOW_COOKIE_LIFETIME_SECONDS = 600;

const KEY_BYTES = 32;

export interface Flow {
  readonly state: string;
  readonly nonce: string;
  readonly verifier: string;
  readonly returnTo: string;
}

export class FlowSealer {
  readonly #key: Uint8Array;

  constructor(key: Uint8Array) {
    if ((key as Uint8Array | undefined)?.length !== KEY_BYTES) {
      throw new IsisError(`isis: stateKey must be ${KEY_BYTES} random bytes`);
    }
    if (key.every((byte) => byte === 0)) {
      throw new IsisError('isis: stateKey must be 32 random bytes, not the zero key');
    }
    this.#key = Uint8Array.from(key);
  }

  seal(flow: Flow, now: Date): Promise<string> {
    const issuedAt = Math.floor(now.getTime() / 1000);
    return new EncryptJWT({
      state: flow.state,
      nonce: flow.nonce,
      verifier: flow.verifier,
      return_to: flow.returnTo,
    })
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + FLOW_COOKIE_LIFETIME_SECONDS)
      .encrypt(this.#key);
  }

  async open(value: string | undefined, now: Date): Promise<Flow> {
    if (value === undefined || value === '') {
      throw new StateMismatchError();
    }
    try {
      const { payload } = await jwtDecrypt(value, this.#key, {
        currentDate: now,
        clockTolerance: 0,
        requiredClaims: ['exp'],
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      });
      return flowOf(payload);
    } catch (failure) {
      throw new StateMismatchError({ cause: failure });
    }
  }
}

function flowOf(payload: Readonly<Record<string, unknown>>): Flow {
  const { state, nonce, verifier, return_to: returnTo } = payload;
  if (
    typeof state !== 'string' ||
    typeof nonce !== 'string' ||
    typeof verifier !== 'string' ||
    typeof returnTo !== 'string'
  ) {
    throw new StateMismatchError();
  }
  return { state, nonce, verifier, returnTo };
}

export function flowCookie(value: string): string {
  return cookieOf(value, FLOW_COOKIE_LIFETIME_SECONDS);
}

export function clearedFlowCookie(): string {
  return cookieOf('', 0);
}

function cookieOf(value: string, maxAgeSeconds: number): string {
  return `${FLOW_COOKIE_NAME}=${value}; Path=/; Max-Age=${maxAgeSeconds}; Secure; HttpOnly; SameSite=Lax`;
}

export function flowCookieValue(cookieHeader: string | undefined): string | undefined {
  const prefix = `${FLOW_COOKIE_NAME}=`;
  return cookieHeader
    ?.split(';')
    .map((pair) => pair.trim())
    .find((pair) => pair.startsWith(prefix))
    ?.slice(prefix.length);
}

export function sameSecret(first: string, second: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(first);
  const right = encoder.encode(second);
  let difference = left.length ^ right.length;
  for (let index = 0; index < Math.max(left.length, right.length); index++) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}
