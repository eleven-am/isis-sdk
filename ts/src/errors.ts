export class IsisError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class NoCredentialError extends IsisError {
  constructor() {
    super('isis: no credential presented');
  }
}

export type InvalidTokenReason =
  | 'disallowed_alg'
  | 'wrong_typ'
  | 'unknown_kid'
  | 'bad_signature'
  | 'wrong_aud'
  | 'wrong_iss'
  | 'expired'
  | 'not_yet_valid'
  | 'malformed'
  | 'wrong_htm'
  | 'wrong_htu'
  | 'replayed'
  | 'sender_constrained'
  | 'dpop_proof'
  | 'inactive'
  | 'stale_authentication'
  | 'unmet_acr';

export class InvalidTokenError extends IsisError {
  readonly reason: InvalidTokenReason;

  constructor(reason: InvalidTokenReason, detail?: string, options?: ErrorOptions) {
    super(
      detail === undefined
        ? `isis: invalid token: ${reason}`
        : `isis: invalid token: ${reason}: ${detail}`,
      options,
    );
    this.reason = reason;
  }
}

export type ProofReason =
  | 'malformed'
  | 'disallowed_alg'
  | 'wrong_typ'
  | 'invalid_jwk'
  | 'weak_key'
  | 'bad_signature'
  | 'missing_jti'
  | 'wrong_htm'
  | 'wrong_htu'
  | 'wrong_iat'
  | 'wrong_ath'
  | 'wrong_jkt'
  | 'replayed'
  | 'missing_proof'
  | 'multiple_proofs';

export class DPoPProofError extends InvalidTokenError {
  readonly proofReason: ProofReason;

  constructor(proofReason: ProofReason, detail: string, options?: ErrorOptions) {
    super('dpop_proof', detail, options);
    this.proofReason = proofReason;
  }
}

export class StateMismatchError extends IsisError {
  constructor(options?: ErrorOptions) {
    super('isis: state does not match the sign-in in progress', options);
  }
}

export class NonceMismatchError extends IsisError {
  constructor() {
    super('isis: nonce does not match the sign-in in progress');
  }
}

export class IssuerMismatchError extends IsisError {
  constructor(detail?: string) {
    super(detail === undefined ? 'isis: issuer mismatch' : `isis: issuer mismatch: ${detail}`);
  }
}

export class KeysUnavailableError extends IsisError {
  constructor(detail: string, options?: ErrorOptions) {
    super(`isis: issuer signing keys unavailable: ${detail}`, options);
  }
}

export class IntrospectionUnavailableError extends IsisError {
  constructor(detail: string, options?: ErrorOptions) {
    super(`isis: token introspection unavailable: ${detail}`, options);
  }
}

export class ReplayUnavailableError extends IsisError {
  constructor(detail: string, options?: ErrorOptions) {
    super(`isis: replay protection unavailable: ${detail}`, options);
  }
}

export class TargetOutsideResourceError extends IsisError {
  constructor() {
    super('isis: the request target is outside the resource');
  }
}

export class UntrustedSourceError extends IsisError {
  constructor() {
    super('isis: the request did not come from a trusted proxy');
  }
}

export class CrossOriginError extends IsisError {
  constructor() {
    super('isis: a session request came from another origin');
  }
}

export class EndSessionUnavailableError extends IsisError {
  constructor() {
    super('isis: the issuer does not advertise an end_session_endpoint');
  }
}

export class ReservedParameterError extends IsisError {
  constructor(name: string) {
    super(`isis: the authorization parameter "${name}" is reserved`);
  }
}

export class UserInfoUnavailableError extends IsisError {
  constructor() {
    super('isis: the issuer does not advertise a userinfo_endpoint');
  }
}

export class SubjectMismatchError extends IsisError {
  constructor(options?: ErrorOptions) {
    super('isis: the subject is not the expected subject', options);
  }
}

export class InvalidReturnToError extends IsisError {
  constructor() {
    super('isis: return path must be a local absolute path');
  }
}

export class InvalidAcrValuesError extends IsisError {
  constructor() {
    super('isis: ACR values must be at most 256 bytes when joined');
  }
}

export interface OAuthErrorFields {
  readonly description?: string;
  readonly status?: number;
  readonly maxAgeSeconds?: number;
  readonly acrValues?: readonly string[];
}

export class OAuthError extends IsisError {
  readonly code: string;
  readonly description: string | undefined;
  readonly status: number | undefined;
  readonly maxAgeSeconds: number | undefined;
  readonly acrValues: readonly string[];

  constructor(code: string, fields: OAuthErrorFields = {}, options?: ErrorOptions) {
    super(describeOAuthError(code, fields), options);
    this.code = code;
    this.description = fields.description;
    this.status = fields.status;
    this.maxAgeSeconds = fields.maxAgeSeconds;
    this.acrValues = fields.acrValues ?? [];
  }
}

function describeOAuthError(code: string, fields: OAuthErrorFields): string {
  const description = fields.description ? `: ${fields.description}` : '';
  const status = fields.status ? ` (status ${fields.status})` : '';
  return `isis: ${code}${description}${status}`;
}
