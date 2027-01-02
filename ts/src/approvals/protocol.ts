/** CIBA approval response limits, error types and retry rules. */

export const minLifetimeSeconds = 1;
export const lifetimeSeconds = 300;
export const pollSeconds = 5;
export const maxBindingBytes = 2048;
export const maxDisplayCharacters = 1000;
export const tokenPath = '/oauth2/token';
export const tokenPrefix = 'isis_approval_';
export const passkeyACR = 'phr';
export const approvedDecision = 'approved';

const oauthCodeShape = /^[a-z][a-z0-9_]{0,63}$/u;

/** An operation UUID already identifies a different frozen action. */
export class ApprovalConflict extends Error {}
/** No approval is available to this grant. */
export class ApprovalUnavailable extends Error {}
/** An issuer response, argument or durable record is invalid. */
export class ApprovalInvalidState extends Error {}
/** The verified caller has no original human approval evidence. */
export class ApprovalOwnerRequired extends Error {}
/** An app resource has not registered the approval action. */
export class ApprovalActionNotEnabled extends Error {}

/** An issuer refusal and its OAuth error code. */
export class ApprovalIssuerError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, httpStatus: number) {
    const safeCode = oauthCodeShape.test(code) ? code : 'invalid_response';
    super(`isis approvals: issuer returned ${safeCode} (${httpStatus})`);
    this.code = safeCode;
    this.httpStatus = httpStatus;
  }
}

/** Maps protocol-specific conditions to public approval errors. */
export function issuerFailure(code: string, status: number): Error {
  if (code === 'approval_operation_conflict')
    return new ApprovalConflict('isis approvals: operation conflict');
  if (code === 'approval_action_not_enabled')
    return new ApprovalActionNotEnabled('isis approvals: action not enabled');
  if (code === 'owner_required') return new ApprovalOwnerRequired('isis approvals: owner required');
  return new ApprovalIssuerError(code, status);
}

/** Tests the integer lifetime or polling bound. */
export function boundedSeconds(value: unknown, minimum: number): value is number {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= minimum &&
    value <= lifetimeSeconds
  );
}

/** Reads delay seconds or an HTTP date from Retry-After. */
export function retryAfterSeconds(header: string, now: number): number {
  if (/^[0-9]+$/u.test(header)) return Math.min(Number(header), 2 ** 32 - 1);
  const retryAt = Date.parse(header);
  return Number.isFinite(retryAt) ? Math.max(0, Math.ceil((retryAt - now) / 1000)) : 0;
}

/** Finishes a definitive consume refusal. */
export function consumeDisposition(code: string): 'refused' | 'expired' | 'unknown' {
  if (code === 'access_denied' || code === 'invalid_token' || code === 'invalid_grant')
    return 'refused';
  return code === 'expired_token' ? 'expired' : 'unknown';
}
