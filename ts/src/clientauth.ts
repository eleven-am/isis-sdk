import * as oauth from 'oauth4webapi';
import { IsisError } from './errors.js';
import type { Profile } from './profile.js';

export type ClientAuth = oauth.ClientAuth;

const publicClients = new WeakSet<ClientAuth>();
const postedSecrets = new WeakMap<ClientAuth, ClientAuth>();

export function clientSecret(secret: string): ClientAuth {
  if (secret === '') {
    throw new IsisError('isis: a client secret is required');
  }
  const basic = oauth.ClientSecretBasic(secret);
  postedSecrets.set(basic, oauth.ClientSecretPost(secret));
  return basic;
}

export function authFor(
  auth: ClientAuth,
  profile: Profile,
  advertised: readonly string[] | undefined,
): ClientAuth {
  const posted = postedSecrets.get(auth);
  return posted !== undefined && profile.postsClientSecret(advertised) ? posted : auth;
}

export function privateKey(key: CryptoKey, keyId: string): ClientAuth {
  if (!isSupportedSigningKey(key)) {
    throw new IsisError('isis: private_key_jwt needs an RS256 or ES256 (P-256) private key');
  }
  return oauth.PrivateKeyJwt({ key, kid: keyId });
}

export function publicClient(): ClientAuth {
  const auth = oauth.None();
  publicClients.add(auth);
  return auth;
}

export function isConfidential(auth: ClientAuth): boolean {
  return !publicClients.has(auth);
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
