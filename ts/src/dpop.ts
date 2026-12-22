import { base64url, calculateJwkThumbprint, compactVerify, EmbeddedJWK, importJWK } from 'jose';
import type { JWK } from 'jose';
import { DPoPProofError, ReplayUnavailableError } from './errors.js';
import { clockedReplayStore, processReplays } from './replay.js';
import { decodeCanonicalBase64Url, parseStrictObject } from './proofjson.js';
import { normalizedTarget } from './target.js';
import type { ReplayStore } from './replay.js';

export const PROOF_TYPE = 'dpop+jwt';
export const PROOF_ALGORITHMS: readonly string[] = ['ES256', 'RS256', 'EdDSA'];

const PROOF_WINDOW_SECONDS = 60;
const REPLAY_LIFETIME_SECONDS = 2 * PROOF_WINDOW_SECONDS;
const MINIMUM_RSA_BITS = 2048;
const MAXIMUM_RSA_BITS = 8192;
const COORDINATE_OCTETS = 32;
const MAXIMUM_PROOF_BYTES = 8192;

export interface DPoPPresentation {
  readonly proof: string | undefined;
  readonly method: string;
  readonly url: string;
  readonly accessToken: string;
  readonly thumbprint: string;
}

interface ProofClaims {
  readonly jti: string;
  readonly htm: string;
  readonly htu: string;
  readonly iat: number;
  readonly ath: string;
}

export async function accessTokenHash(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return base64url.encode(new Uint8Array(digest));
}

export class DPoPVerifier {
  readonly #now: () => Date;
  readonly #replays: ReplayStore;

  constructor(now: () => Date, replays: ReplayStore = clockedReplayStore(processReplays, now)) {
    this.#now = now;
    this.#replays = replays;
  }

  async verify(presentation: DPoPPresentation): Promise<void> {
    const { key, claims } = await this.#parse(presentation.proof);
    await this.#checkBinding(claims, presentation);
    const thumbprint = await calculateJwkThumbprint(key, 'sha256');
    if (thumbprint !== presentation.thumbprint) {
      throw new DPoPProofError('wrong_jkt', 'the proof key does not match the token binding');
    }
    const expiresAt = new Date((claims.iat + REPLAY_LIFETIME_SECONDS) * 1000);
    if (!(await this.#remember(`${thumbprint}.${claims.jti}`, expiresAt))) {
      throw new DPoPProofError('replayed', 'the proof has been used before');
    }
  }

  async #remember(key: string, expiresAt: Date): Promise<boolean> {
    try {
      return await this.#replays.remember(key, expiresAt);
    } catch (failure) {
      throw new ReplayUnavailableError(
        failure instanceof Error ? failure.message : String(failure),
        { cause: failure },
      );
    }
  }

  async #parse(proof: string | undefined): Promise<{ key: JWK; claims: ProofClaims }> {
    if (proof === undefined || proof === '') {
      throw new DPoPProofError('missing_proof', 'the request carries no DPoP proof');
    }
    if (proof.length > MAXIMUM_PROOF_BYTES) {
      throw new DPoPProofError('malformed', 'the proof is too large');
    }
    if (proof.includes(',')) {
      throw new DPoPProofError('multiple_proofs', 'the request carries more than one DPoP proof');
    }
    const key = await publicKeyOf(parseHeader(proof));
    if (isWeakRsaKey(key)) {
      throw new DPoPProofError('weak_key', 'the proof key is too small');
    }
    const verified = await compactVerify(proof, EmbeddedJWK, {
      algorithms: [...PROOF_ALGORITHMS],
    }).catch((failure: unknown) => {
      throw new DPoPProofError('bad_signature', 'the proof signature does not verify', {
        cause: failure,
      });
    });
    return { key, claims: parseClaims(verified.payload) };
  }

  async #checkBinding(claims: ProofClaims, presentation: DPoPPresentation): Promise<void> {
    if (claims.jti === '') {
      throw new DPoPProofError('missing_jti', 'the proof needs a jti');
    }
    if (claims.htm !== presentation.method) {
      throw new DPoPProofError('wrong_htm', 'the proof is for another method');
    }
    const target = normalizedTarget(claims.htu);
    if (target === '' || target !== normalizedTarget(presentation.url)) {
      throw new DPoPProofError('wrong_htu', 'the proof is for another URL');
    }
    const ageSeconds = this.#now().getTime() / 1000 - claims.iat;
    if (claims.iat === 0 || Math.abs(ageSeconds) > PROOF_WINDOW_SECONDS) {
      throw new DPoPProofError('wrong_iat', 'the proof is not fresh');
    }
    if (claims.ath !== (await accessTokenHash(presentation.accessToken))) {
      throw new DPoPProofError('wrong_ath', 'the proof does not match the access token');
    }
  }
}

function parseClaims(payload: Uint8Array): ProofClaims {
  const claims = parseStrictObject(payload);
  if (claims === undefined) {
    throw new DPoPProofError('malformed', 'the proof claims are malformed');
  }
  return {
    jti: text(claims.jti),
    htm: text(claims.htm),
    htu: text(claims.htu),
    iat: typeof claims.iat === 'number' ? claims.iat : 0,
    ath: text(claims.ath),
  };
}

const KEY_PARAMETERS: Record<string, readonly string[]> = {
  EC: ['kty', 'crv', 'x', 'y'],
  RSA: ['kty', 'n', 'e'],
  OKP: ['kty', 'crv', 'x'],
};
const OPTIONAL_KEY_MEMBERS = ['use', 'alg', 'key_ops', 'ext', 'kid'];
const KEY_FAMILIES: Record<string, { kty: string; crv?: string }> = {
  ES256: { kty: 'EC', crv: 'P-256' },
  RS256: { kty: 'RSA' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519' },
};
const FOREIGN_KEY_SOURCE_MEMBERS = ['x5c', 'x5u', 'jku'];

interface ProofHeader {
  readonly alg: string;
  readonly jwk: unknown;
}

function parseHeader(proof: string): ProofHeader {
  const notJwt = () => new DPoPProofError('malformed', 'the proof is not a signed JWT');
  const segments = proof.split('.');
  if (segments.length !== 3) {
    throw notJwt();
  }
  const [header, payload, signature] = segments.map((segment) => decodeCanonicalBase64Url(segment));
  if (header === undefined || payload === undefined || signature === undefined) {
    throw notJwt();
  }
  const members = parseStrictObject(header);
  if (members === undefined) {
    throw notJwt();
  }
  if (typeof members.alg !== 'string' || !PROOF_ALGORITHMS.includes(members.alg)) {
    throw new DPoPProofError('disallowed_alg', 'the proof algorithm is not accepted');
  }
  if (members.typ !== PROOF_TYPE) {
    throw new DPoPProofError('wrong_typ', 'the proof type must be dpop+jwt');
  }
  if (FOREIGN_KEY_SOURCE_MEMBERS.some((member) => member in members)) {
    throw new DPoPProofError('malformed', 'the proof key must be carried in jwk');
  }
  return { alg: members.alg, jwk: members.jwk };
}

async function publicKeyOf(header: ProofHeader): Promise<JWK> {
  const unusable = () => new DPoPProofError('invalid_jwk', 'the proof must carry its public key');
  const key = header.jwk;
  if (typeof key !== 'object' || key === null || Array.isArray(key)) {
    throw unusable();
  }
  const members = key as Record<string, unknown>;
  const family = KEY_FAMILIES[header.alg];
  if (
    family === undefined ||
    !keyMembersAllowed(members, header.alg) ||
    !keyParametersCanonical(members, header.alg) ||
    members.kty !== family.kty ||
    (family.crv !== undefined && members.crv !== family.crv)
  ) {
    throw unusable();
  }
  try {
    await importJWK(members as JWK, header.alg);
  } catch (failure) {
    throw new DPoPProofError('invalid_jwk', 'the proof must carry its public key', {
      cause: failure,
    });
  }
  return members;
}

function keyMembersAllowed(members: Record<string, unknown>, algorithm: string): boolean {
  const family = KEY_FAMILIES[algorithm];
  const parameters = family === undefined ? [] : (KEY_PARAMETERS[family.kty] ?? []);
  return (
    parameters.every((name) => name in members) &&
    Object.entries(members).every(([name, value]) =>
      parameters.includes(name)
        ? typeof value === 'string' && value !== ''
        : OPTIONAL_KEY_MEMBERS.includes(name) && optionalMemberAllowed(name, value, algorithm),
    )
  );
}

const BINARY_PARAMETERS: Record<string, readonly string[]> = {
  ES256: ['x', 'y'],
  RS256: ['n', 'e'],
  EdDSA: ['x'],
};

function keyParametersCanonical(members: Record<string, unknown>, algorithm: string): boolean {
  const octets: Uint8Array[] = [];
  for (const name of BINARY_PARAMETERS[algorithm] ?? []) {
    const decoded = decodeCanonicalBase64Url(text(members[name]));
    if (decoded === undefined) {
      return false;
    }
    octets.push(decoded);
  }
  if (algorithm === 'RS256') {
    const [modulus, exponent] = octets;
    return (
      isMinimalInteger(modulus) &&
      isMinimalInteger(exponent) &&
      bitLength(modulus) <= MAXIMUM_RSA_BITS
    );
  }
  return octets.every((coordinate) => coordinate.length === COORDINATE_OCTETS);
}

function isMinimalInteger(octets: Uint8Array | undefined): octets is Uint8Array {
  return octets !== undefined && octets.length > 0 && octets[0] !== 0;
}

function optionalMemberAllowed(name: string, value: unknown, algorithm: string): boolean {
  switch (name) {
    case 'use':
      return value === 'sig';
    case 'alg':
      return value === algorithm;
    case 'key_ops':
      return (
        Array.isArray(value) &&
        value.every((operation) => typeof operation === 'string') &&
        value.includes('verify') &&
        new Set(value).size === value.length
      );
    case 'ext':
      return typeof value === 'boolean';
    default:
      return typeof value === 'string';
  }
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function isWeakRsaKey(key: JWK): boolean {
  return key.kty === 'RSA' && bitLength(base64url.decode(key.n ?? '')) < MINIMUM_RSA_BITS;
}

function bitLength(octets: Uint8Array | undefined): number {
  const first = octets?.[0] ?? 0;
  return ((octets?.length ?? 1) - 1) * 8 + (32 - Math.clz32(first));
}
