import { base64url } from 'jose';
import type { IDToken } from 'oauth4webapi';
import { InvalidTokenError } from './errors.js';
import type { KeySet } from './keyset.js';

export async function checkIdToken(
  keys: KeySet,
  idToken: string,
  accessToken: string,
  claims: IDToken,
): Promise<void> {
  await keys.verify(idToken);
  if (claims.at_hash !== undefined) {
    await checkAccessTokenHash(claims.at_hash, accessToken);
  }
}

async function checkAccessTokenHash(claimed: unknown, accessToken: string): Promise<void> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken));
  const expected = base64url.encode(new Uint8Array(digest).subarray(0, digest.byteLength / 2));
  if (claimed !== expected) {
    throw new InvalidTokenError('malformed', 'at_hash does not match the access token');
  }
}
