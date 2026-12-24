import type { DPoPProof } from './dpop.js';
import type { SigningAlgorithm } from './mint.js';

export interface FakeClient {
  readonly id: string;
  readonly secret?: string;
  readonly publicKey?: CryptoKey;
  readonly public?: boolean;
  readonly redirectUri?: string;
}

export interface FakeLogin {
  readonly subject: string;
  readonly sessionId: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly name?: string;
  readonly givenName?: string;
  readonly familyName?: string;
  readonly groups?: readonly string[];
  readonly nonce?: string;
  readonly amr?: readonly string[];
}

export interface TokenRequest {
  readonly form: URLSearchParams;
  readonly headers: Headers;
  readonly assertionId?: string;
  readonly dpop?: DPoPProof;
}

export interface FakeIssuerOptions {
  readonly now?: () => Date;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly issuerPath?: string;
  readonly withoutSessionId?: boolean;
  readonly nullSessionId?: boolean;
  readonly omitEndSession?: boolean;
  readonly withoutTokenEndpoint?: boolean;
}
