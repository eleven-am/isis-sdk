import { calculateJwkThumbprint, compactVerify, EmbeddedJWK, exportJWK, SignJWT } from 'jose';
import type { CryptoKeyPair } from 'oauth4webapi';
import { accessTokenHash, PROOF_ALGORITHMS } from '../dpop.js';

export { accessTokenHash };

export interface DPoPProof {
  readonly method: string;
  readonly url: string;
  readonly nonce?: string;
  readonly accessTokenHash?: string;
  readonly id: string;
  readonly issuedAt: number;
  readonly thumbprint: string;
}

export async function parseDPoPProof(proof: string): Promise<DPoPProof> {
  const verified = await compactVerify(proof, EmbeddedJWK, {
    algorithms: [...PROOF_ALGORITHMS],
  }).catch((failure: unknown) => {
    throw new Error('unreadable proof', { cause: failure });
  });
  if (verified.protectedHeader.typ !== 'dpop+jwt' || verified.protectedHeader.jwk === undefined) {
    throw new Error('proof header is not a DPoP header');
  }
  const claims = JSON.parse(new TextDecoder().decode(verified.payload)) as Record<string, unknown>;
  return {
    method: text(claims.htm),
    url: text(claims.htu),
    id: text(claims.jti),
    issuedAt: typeof claims.iat === 'number' ? claims.iat : 0,
    thumbprint: await calculateJwkThumbprint(verified.protectedHeader.jwk, 'sha256'),
    ...(typeof claims.nonce === 'string' ? { nonce: claims.nonce } : {}),
    ...(typeof claims.ath === 'string' ? { accessTokenHash: claims.ath } : {}),
  };
}

export function proofOf(request: Request): Promise<DPoPProof> {
  return parseDPoPProof(request.headers.get('dpop') ?? '');
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

export type DPoPAlgorithm = 'ES256' | 'RS256' | 'EdDSA';

export interface DPoPProofSpec {
  readonly key: CryptoKeyPair;
  readonly algorithm?: DPoPAlgorithm;
  readonly method: string;
  readonly url: string;
  readonly accessToken?: string;
  readonly claims?: Readonly<Record<string, unknown>>;
}

export async function signDPoPProof(spec: DPoPProofSpec): Promise<string> {
  const claims: Record<string, unknown> = {
    jti: crypto.randomUUID(),
    htm: spec.method,
    htu: spec.url,
    iat: Math.floor(Date.now() / 1000),
    ...(spec.accessToken === undefined ? {} : { ath: await accessTokenHash(spec.accessToken) }),
    ...spec.claims,
  };
  const present = Object.fromEntries(
    Object.entries(claims).filter(([, value]) => value !== undefined),
  );
  return new SignJWT(present)
    .setProtectedHeader({
      alg: spec.algorithm ?? 'ES256',
      typ: 'dpop+jwt',
      jwk: await exportJWK(spec.key.publicKey),
    })
    .sign(spec.key.privateKey);
}

export async function proofThumbprint(key: CryptoKeyPair): Promise<string> {
  return calculateJwkThumbprint(await exportJWK(key.publicKey), 'sha256');
}
