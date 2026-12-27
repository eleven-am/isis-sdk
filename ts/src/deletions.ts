import { parseChallenge } from './challenge.js';
import { OAuthError } from './errors.js';

export const ACCOUNT_DELETIONS_PATH = '/api/account-deletions';
export const ACCOUNT_DELETIONS_SCOPE = 'isis.account_deletions';
export const BUILT_IN_RESOURCE_PATH = '/mcp';
export const DELETIONS_PAGE_SIZE = 100;

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-](\d{2}):(\d{2}))$/;

/** A person isis has deleted. Delivery is at least once, so handlers must be idempotent. */
export interface AccountDeletion {
  /** The position in the feed; it grows with every deletion. */
  readonly seq: number;
  /** The `sub` claim the person had. */
  readonly subject: string;
  /** When isis deleted the person. */
  readonly deletedAt: Date;
}

/** One page of the account deletions feed. */
export interface DeletionsPage {
  /** The deletions after the requested cursor, in `seq` order; empty at the end of the feed. */
  readonly deletions: readonly AccountDeletion[];
  /** The cursor for the next request: the last `seq`, or the requested cursor for an empty page. */
  readonly next: number;
}

/** Handles one deletion; it must be idempotent because delivery is at least once. */
export type DeletionHandler = (deletion: AccountDeletion) => void | Promise<void>;

/**
 * Turns a non-200 feed response into the error to throw: the code of its challenge, or of its
 * JSON error body, with the HTTP status.
 */
export async function deletionsRefusal(response: Response): Promise<OAuthError> {
  const status = response.status;
  const challenge = parseChallenge(response.headers);
  if (challenge !== undefined) {
    return new OAuthError(challenge.code, {
      ...(challenge.description === undefined ? {} : { description: challenge.description }),
      status,
    });
  }
  const body: unknown = await response.json().catch(() => undefined);
  const fields = isRecord(body) ? body : {};
  if (typeof fields.error === 'string' && fields.error !== '') {
    const description =
      typeof fields.error_description === 'string' ? fields.error_description : undefined;
    return new OAuthError(fields.error, {
      ...(description === undefined ? {} : { description }),
      status,
    });
  }
  return new OAuthError('invalid_response', {
    description: 'the account deletions request was refused without a challenge',
    status,
  });
}

/**
 * Checks a feed response against the contract and decodes it. Throws an `OAuthError` with the
 * code `invalid_response` for a missing field, a `seq` that is not an integer greater than the
 * previous one (or `after`), a `next` that is not the last `seq` (or `after` for an empty page),
 * a time that is not RFC 3339 or a subject that is not a UUID.
 */
export function decodeDeletionsPage(body: unknown, after: number): DeletionsPage {
  if (!isRecord(body) || !Array.isArray(body.deletions) || !isCursor(body.next)) {
    throw invalidFeed('response lacks deletions or next');
  }
  let cursor = after;
  const deletions: AccountDeletion[] = [];
  for (const record of body.deletions as unknown[]) {
    const deletion = parseRecord(record, cursor);
    deletions.push(deletion);
    cursor = deletion.seq;
  }
  if (body.next !== cursor) {
    throw invalidFeed('next is not the last seq, or after for an empty page');
  }
  return { deletions, next: cursor };
}

function parseRecord(record: unknown, previous: number): AccountDeletion {
  if (
    !isRecord(record) ||
    typeof record.seq !== 'number' ||
    typeof record.subject !== 'string' ||
    typeof record.deleted_at !== 'string'
  ) {
    throw invalidFeed('deletion lacks seq, subject or deleted_at');
  }
  if (!Number.isSafeInteger(record.seq) || record.seq <= previous) {
    throw invalidFeed('seq does not increase past the cursor');
  }
  if (!UUID.test(record.subject)) {
    throw invalidFeed('subject is not a UUID');
  }
  const deletedAt = parseRfc3339(record.deleted_at);
  if (deletedAt === undefined) {
    throw invalidFeed('deleted_at is not an RFC 3339 time');
  }
  return { seq: record.seq, subject: record.subject, deletedAt };
}

/** Parses an RFC 3339 date-time; `Date.parse` alone accepts far more than the format allows. */
function parseRfc3339(text: string): Date | undefined {
  const match = RFC3339.exec(text);
  if (match === null) {
    return undefined;
  }
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const calendar = new Date(Date.UTC(year, month - 1, day));
  calendar.setUTCFullYear(year);
  const real =
    calendar.getUTCFullYear() === year &&
    calendar.getUTCMonth() === month - 1 &&
    calendar.getUTCDate() === day;
  const offsetHours = Number(match[9] ?? 0);
  const offsetMinutes = Number(match[10] ?? 0);
  if (!real || hour > 23 || minute > 59 || second > 59 || offsetHours > 23 || offsetMinutes > 59) {
    return undefined;
  }
  const instant = new Date(text);
  return Number.isNaN(instant.getTime()) ? undefined : instant;
}

function isCursor(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function invalidFeed(problem: string): OAuthError {
  return new OAuthError('invalid_response', {
    description: `the account deletions ${problem}`,
    status: 200,
  });
}
