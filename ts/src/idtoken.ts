import { base64url, decodeProtectedHeader } from 'jose';
import type { IDToken } from 'oauth4webapi';
import { InvalidTokenError } from './errors.js';
import type { Issuer } from './issuer.js';

export async function checkIdToken(
  issuer: Issuer,
  idToken: string,
  accessToken: string,
  claims: IDToken,
): Promise<void> {
  await issuer.keys.verify(idToken, issuer.profile.algorithms);
  if (claims.at_hash !== undefined) {
    await checkAccessTokenHash(claims.at_hash, accessToken, decodeProtectedHeader(idToken).alg);
  }
}

async function checkAccessTokenHash(
  claimed: unknown,
  accessToken: string,
  algorithm: string | undefined,
): Promise<void> {
  const digest = await crypto.subtle.digest(
    hashFor(algorithm),
    new TextEncoder().encode(accessToken),
  );
  const expected = base64url.encode(new Uint8Array(digest).subarray(0, digest.byteLength / 2));
  if (claimed !== expected) {
    throw new InvalidTokenError('malformed', 'at_hash does not match the access token');
  }
}

function hashFor(algorithm: string | undefined): string {
  if (algorithm?.endsWith('384') === true) {
    return 'SHA-384';
  }
  if (algorithm?.endsWith('512') === true || algorithm === 'EdDSA') {
    return 'SHA-512';
  }
  return 'SHA-256';
}
