import * as oauth from 'oauth4webapi';
import { IsisError } from './errors.js';

export type ClientAuth = oauth.ClientAuth;

export function clientSecret(secret: string): ClientAuth {
  if (secret === '') {
    throw new IsisError('isis: a client secret is required');
  }
  return oauth.ClientSecretBasic(secret);
}

export function privateKey(key: CryptoKey, keyId: string): ClientAuth {
  if (!isSupportedSigningKey(key)) {
    throw new IsisError('isis: private_key_jwt needs an RS256 or ES256 (P-256) private key');
  }
  return oauth.PrivateKeyJwt({ key, kid: keyId });
}

function isSupportedSigningKey(key: CryptoKey): boolean {
  if (key.type !== 'private' || !key.usages.includes('sign')) {
    return false;
  }
  const algorithm = key.algorithm as { name: string; hash?: { name: string }; namedCurve?: string };
  if (algorithm.name === 'RSASSA-PKCS1-v1_5') {
    return algorithm.hash?.name === 'SHA-256';
  }
  return algorithm.name === 'ECDSA' && algorithm.namedCurve === 'P-256';
}
