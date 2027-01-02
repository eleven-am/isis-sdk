/** Canonical digest framing and approval deadline rules. */
import { base64url } from 'jose';
import type { ApprovalStatus } from './model.js';

const text = new TextEncoder();
const actionShape = /^[a-z][a-z0-9._-]{0,63}(?![\s\S])/u;
const versionShape = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?![\s\S])/u;
const maximumArguments = 1 << 20;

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

/** Encodes the version, action and exact application-supplied argument bytes for approval. */
export async function actionApprovalDigest(
  actionType: string,
  version: string,
  args: Uint8Array,
): Promise<string> {
  if (
    !actionShape.test(actionType) ||
    !versionShape.test(version) ||
    args.length > maximumArguments
  ) {
    throw new Error('isis approvals: invalid action, version, or argument size');
  }
  return framedApprovalDigest('isis.approval.action.v1\0', [
    text.encode(actionType),
    text.encode(version),
    args,
  ]);
}

export function approvalLive(deadline: number | undefined, now: number): boolean {
  return deadline !== undefined && Number.isSafeInteger(deadline) && now < deadline;
}

export function approvalPollDisposition(code: string, interval: number): [ApprovalStatus, number] {
  switch (code) {
    case 'authorization_pending':
      return ['pending', interval];
    case 'slow_down':
      return ['pending', Math.min(interval + 5, 300)];
    case 'access_denied':
      return ['refused', interval];
    case 'expired_token':
      return ['expired', interval];
    default:
      return ['unknown', interval];
  }
}
