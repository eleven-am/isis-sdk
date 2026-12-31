/** The dedicated Streams ticket profile, including canonical identifiers and exact response fields. */
import { IsisError, OAuthError } from './errors.js';

export const STREAM_RESPONSE_TYPE = 'https://isis.maix.ovh/token-types/isis-stream-read';
const STREAM_DETAILS_TYPE = 'isis_stream_read';
const MAXIMUM_TICKET_SECONDS = 3600;

const namespace = /^[a-z0-9][a-z0-9-]{0,62}$/;
const stream = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const person = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The distinct read-ticket result. Its value is never an ordinary Bearer token. */
export interface IssuedStreamTicket {
  readonly value: string;
  readonly expiresAt: Date;
}

function fullMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

/** Tests the canonical namespace grammar without normalizing the input. */
export function validStreamNamespace(value: string): boolean {
  return fullMatch(namespace, value);
}

/** Tests for one canonical namespace followed by a slash and one stream component. */
export function validStreamId(value: string): boolean {
  const [namespace, component, extra] = value.split('/');
  return (
    namespace !== undefined &&
    component !== undefined &&
    extra === undefined &&
    validStreamNamespace(namespace) &&
    fullMatch(stream, component)
  );
}

function validOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === value;
  } catch {
    return false;
  }
}

export function streamParameters(
  resource: string,
  streamId: string,
  recipient: string,
): Record<string, string> {
  if (
    !validOrigin(resource) ||
    !validStreamId(streamId) ||
    !fullMatch(person, recipient) ||
    recipient === '00000000-0000-0000-0000-000000000000'
  ) {
    throw new IsisError(
      'isis: Streams needs an HTTPS origin, a canonical stream ID and a person ID',
    );
  }
  return {
    resource,
    authorization_details: JSON.stringify([
      { type: STREAM_DETAILS_TYPE, stream_id: streamId, recipient },
    ]),
  };
}

export function issuedStreamTicket(input: unknown, now: Date): IssuedStreamTicket {
  const response =
    typeof input === 'object' && input !== null && !Array.isArray(input)
      ? (input as Record<string, unknown>)
      : {};
  const seconds = response.expires_in;
  if (
    response.token_type !== STREAM_RESPONSE_TYPE ||
    typeof response.access_token !== 'string' ||
    response.access_token === '' ||
    'refresh_token' in response ||
    'id_token' in response ||
    typeof seconds !== 'number' ||
    !Number.isInteger(seconds) ||
    seconds <= 0 ||
    seconds > MAXIMUM_TICKET_SECONDS
  ) {
    throw new OAuthError('invalid_response', {
      description: 'the Streams ticket response is invalid',
      status: 200,
    });
  }
  return { value: response.access_token, expiresAt: new Date(now.getTime() + seconds * 1000) };
}
