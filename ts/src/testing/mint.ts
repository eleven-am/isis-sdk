import { exportJWK, exportSPKI, generateKeyPair, SignJWT } from 'jose';
import type { JWK } from 'jose';
import type { Caller } from '../caller.js';
import { TYPE_ACCESS_TOKEN, TYPE_ASSERTION, TYPE_LOGOUT_TOKEN } from '../jwt.js';

const SIGNING_KEY_BITS = 3072;
const ASSERTION_LIFETIME_SECONDS = 60;
const LOGOUT_TOKEN_LIFETIME_SECONDS = 120;
const ACCESS_TOKEN_LIFETIME_SECONDS = 3600;

export const BACK_CHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

export interface AccessTokenSpec {
  readonly resource: string;
  readonly caller: Caller;
  readonly lifetimeSeconds?: number;
  readonly thumbprint?: string;
}

export interface LogoutTokenSpec {
  readonly clientId: string;
  readonly subject?: string;
  readonly sessionId?: string;
  readonly withNonce?: boolean;
  readonly noEvent?: boolean;
}

interface SigningKey {
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
}

async function newSigningKey(): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair('RS256', {
    modulusLength: SIGNING_KEY_BITS,
    extractable: true,
  });
  return { kid: `isis-${crypto.randomUUID()}`, privateKey, publicKey };
}

export function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

export class TokenMint {
  readonly url: string;
  readonly now: () => Date;
  #keys: SigningKey[] = [];

  constructor(url: string, now: () => Date) {
    this.url = url;
    this.now = now;
  }

  async rotateKey(): Promise<void> {
    this.#keys = [await newSigningKey()];
  }

  async publishedKeys(): Promise<JWK[]> {
    return Promise.all(
      this.#keys.map(async (key) => ({
        ...(await exportJWK(key.publicKey)),
        kid: key.kid,
        alg: 'RS256',
        use: 'sig',
      })),
    );
  }

  publicKeyPem(): Promise<string> {
    return exportSPKI(this.#signingKey().publicKey);
  }

  standardClaims(audience: string, lifetimeSeconds: number): Record<string, unknown> {
    const issuedAt = Math.floor(this.now().getTime() / 1000);
    return {
      iss: this.url,
      aud: audience,
      iat: issuedAt,
      nbf: issuedAt,
      exp: issuedAt + lifetimeSeconds,
      jti: randomId(),
    };
  }

  sign(type: string, claims: Record<string, unknown>): Promise<string> {
    const key = this.#signingKey();
    return new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: key.kid, typ: type })
      .sign(key.privateKey);
  }

  assertionFor(audience: string, caller: Caller): Promise<string> {
    return this.sign(TYPE_ASSERTION, {
      ...this.standardClaims(audience, ASSERTION_LIFETIME_SECONDS),
      ...callerClaims(caller),
    });
  }

  accessToken(spec: AccessTokenSpec): Promise<string> {
    const claims = callerClaims(spec.caller);
    delete claims.credential;
    return this.sign(TYPE_ACCESS_TOKEN, {
      ...this.standardClaims(spec.resource, spec.lifetimeSeconds ?? ACCESS_TOKEN_LIFETIME_SECONDS),
      ...claims,
      client_id: spec.caller.clientId ?? '',
      scope: scopeClaim(spec.caller),
      groups: [...spec.caller.groups],
      ...(spec.thumbprint === undefined ? {} : { cnf: { jkt: spec.thumbprint } }),
    });
  }

  logoutToken(spec: LogoutTokenSpec): Promise<string> {
    return this.sign(TYPE_LOGOUT_TOKEN, {
      ...this.standardClaims(spec.clientId, LOGOUT_TOKEN_LIFETIME_SECONDS),
      ...(spec.subject === undefined ? {} : { sub: spec.subject }),
      ...(spec.sessionId === undefined ? {} : { sid: spec.sessionId }),
      ...(spec.noEvent === true ? {} : { events: { [BACK_CHANNEL_LOGOUT_EVENT]: {} } }),
      ...(spec.withNonce === true ? { nonce: 'forbidden' } : {}),
    });
  }

  #signingKey(): SigningKey {
    return this.#keys[this.#keys.length - 1] as SigningKey;
  }
}

function scopeClaim(caller: Caller): string {
  return [...caller.scopes].sort().join(' ');
}

function callerClaims(caller: Caller): Record<string, unknown> {
  const claims: Record<string, unknown> = {
    sub: caller.subject,
    credential: caller.credential,
    subject_type: caller.kind,
  };
  setUnlessEmpty(claims, 'client_id', caller.clientId);
  setUnlessEmpty(claims, 'scope', scopeClaim(caller));
  if (caller.groups.length > 0) {
    claims.groups = [...caller.groups];
  }
  if (caller.actor !== undefined) {
    claims.act = { sub: caller.actor };
  }
  if (caller.person !== undefined) {
    claims.email_verified = caller.person.emailVerified;
    setUnlessEmpty(claims, 'email', caller.person.email);
    setUnlessEmpty(claims, 'name', caller.person.name);
    setUnlessEmpty(claims, 'given_name', caller.person.givenName);
    setUnlessEmpty(claims, 'family_name', caller.person.familyName);
    setUnlessEmpty(claims, 'picture', caller.person.picture);
  }
  if (caller.authTime !== undefined) {
    claims.auth_time = Math.floor(caller.authTime.getTime() / 1000);
  }
  setUnlessEmpty(claims, 'acr', caller.acr);
  setUnlessEmpty(claims, 'service_name', caller.service?.name);
  setUnlessEmpty(claims, 'service_slug', caller.service?.slug);
  setUnlessEmpty(claims, 'owner_id', caller.service?.ownerId);
  return claims;
}

export function setUnlessEmpty(
  claims: Record<string, unknown>,
  name: string,
  value: string | undefined,
): void {
  if (value !== undefined && value !== '') {
    claims[name] = value;
  }
}
