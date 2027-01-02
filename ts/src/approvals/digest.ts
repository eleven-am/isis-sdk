/** Canonical digest framing and approval deadline rules. */
import { base64url } from 'jose';
import type { ApprovalStatus } from './model.js';
import { ApprovalInvalidState, lifetimeSeconds, pollSeconds } from './protocol.js';

const text = new TextEncoder();
const actionShape = /^[a-z][a-z0-9._-]{0,63}$/u;
const versionShape = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const maximumArguments = 1 << 20;

/** Hashes length-delimited fields under an explicit domain prefix. */
export async function framedApprovalDigest(
  domain: string,
  parts: readonly Uint8Array[],
): Promise<string> {
  const prefix = text.encode(domain);
  const bytes = new Uint8Array(
    prefix.length + parts.reduce((size, part) => size + part.length + 4, 0),
  );
  const lengths = new DataView(bytes.buffer);
  bytes.set(prefix);
  let offset = prefix.length;
  for (const part of parts) {
    lengths.setUint32(offset, part.length);
    bytes.set(part, offset + 4);
    offset += part.length + 4;
  }
  return base64url.encode(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

/** Encodes the action, version and exact application-supplied argument bytes for approval. */
export async function actionApprovalDigest(
  actionType: string,
  version: string,
  args: Uint8Array,
): Promise<string> {
  if (!validActionVersion(actionType, version) || args.length > maximumArguments) {
    throw new ApprovalInvalidState('isis approvals: invalid action, version, or argument size');
  }
  return framedApprovalDigest('isis.approval.action.v1\0', [
    text.encode(actionType),
    text.encode(version),
    args,
  ]);
}

/** Checks the exclusive issuer deadline without grace. */
export function approvalLive(deadline: number | undefined, now: number): boolean {
  return deadline !== undefined && Number.isSafeInteger(deadline) && now < deadline;
}

/** Validates the action name and encoding version. */
export function validActionVersion(actionType: string, version: string): boolean {
  return actionShape.test(actionType) && versionShape.test(version);
}

/** Maps a CIBA error to a disposition and base poll interval. */
export function approvalPollDisposition(
  code: string,
  intervalSeconds: number,
): {
  readonly status: ApprovalStatus;
  readonly intervalSeconds: number;
} {
  switch (code) {
    case 'authorization_pending':
    case 'temporarily_unavailable':
      return { status: 'pending', intervalSeconds };
    case 'slow_down':
      return {
        status: 'pending',
        intervalSeconds: Math.min(intervalSeconds + pollSeconds, lifetimeSeconds),
      };
    case 'access_denied':
      return { status: 'refused', intervalSeconds };
    case 'expired_token':
      return { status: 'expired', intervalSeconds };
    default:
      return { status: 'unknown', intervalSeconds };
  }
}
