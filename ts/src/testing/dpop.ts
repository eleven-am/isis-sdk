import { base64url, calculateJwkThumbprint, compactVerify, EmbeddedJWK } from 'jose';

export interface DPoPProof {
  readonly method: string;
  readonly url: string;
  readonly nonce?: string;
  readonly accessTokenHash?: string;
  readonly id: string;
  readonly issuedAt: number;
  readonly thumbprint: string;
}

const PROOF_ALGORITHMS = ['ES256', 'RS256', 'EdDSA'];

export async function parseDPoPProof(proof: string): Promise<DPoPProof> {
  const verified = await compactVerify(proof, EmbeddedJWK, { algorithms: PROOF_ALGORITHMS }).catch(
    (failure: unknown) => {
      throw new Error('unreadable proof', { cause: failure });
    },
  );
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

export async function accessTokenHash(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return base64url.encode(new Uint8Array(digest));
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}
