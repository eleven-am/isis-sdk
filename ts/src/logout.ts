import { InvalidTokenError, KeysUnavailableError } from './errors.js';
import type { Issuer } from './issuer.js';
import { TypedVerifier } from './jwt.js';
import { TYPE_LOGOUT_TOKEN } from './profile.js';

export const BACK_CHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
export const BACK_CHANNEL_BODY_LIMIT = 64 << 10;

const LOGOUT_TOKEN_FIELD = 'logout_token';
const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';

export interface LogoutNotice {
  readonly subject?: string;
  readonly sessionId?: string;
  readonly tokenId: string;
}

export type LogoutHandler = (notice: LogoutNotice) => void | Promise<void>;

export function backChannelLogout(
  issuer: Issuer,
  clientId: string,
  handle: LogoutHandler,
): (request: Request) => Promise<Response> {
  const verifier = new TypedVerifier(issuer, clientId, TYPE_LOGOUT_TOKEN);
  return async (request) => {
    if (request.method !== 'POST') {
      return methodNotAllowed();
    }
    const form = await readForm(request);
    if (form === undefined) {
      return refusal(400);
    }
    let notice: LogoutNotice;
    try {
      notice = await verifyLogoutToken(verifier, form.get(LOGOUT_TOKEN_FIELD) ?? '');
    } catch (failure) {
      if (failure instanceof KeysUnavailableError) {
        return refusal(503);
      }
      if (failure instanceof InvalidTokenError) {
        return refusal(400);
      }
      throw failure;
    }
    try {
      await handle(notice);
    } catch {
      return refusal(500);
    }
    return new Response(null, { status: 200, headers: { 'cache-control': 'no-store' } });
  };
}

async function verifyLogoutToken(verifier: TypedVerifier, token: string): Promise<LogoutNotice> {
  const claims = await verifier.verify(token);
  const events = claims.events;
  if (typeof events !== 'object' || events === null || !(BACK_CHANNEL_EVENT in events)) {
    throw new InvalidTokenError('malformed', 'logout event missing');
  }
  if ('nonce' in claims) {
    throw new InvalidTokenError('malformed', 'a logout token must not carry a nonce');
  }
  const subject = optionalText(claims.sub, 'sub');
  const sessionId = optionalText(claims.sid, 'sid');
  if (subject === undefined && sessionId === undefined) {
    throw new InvalidTokenError('malformed', 'sub or sid is required');
  }
  const tokenId = optionalText(claims.jti, 'jti');
  if (tokenId === undefined) {
    throw new InvalidTokenError('malformed', 'jti is required');
  }
  return {
    tokenId,
    ...(subject === undefined ? {} : { subject }),
    ...(sessionId === undefined ? {} : { sessionId }),
  };
}

function optionalText(value: unknown, name: string): string | undefined {
  if (value === undefined || value === null || value === '') {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new InvalidTokenError('malformed', `${name} must be a string`);
  }
  return value;
}

async function readForm(request: Request): Promise<URLSearchParams | undefined> {
  const text = await readBounded(request);
  if (text === undefined) {
    return undefined;
  }
  const isForm = request.headers.get('content-type')?.toLowerCase().startsWith(FORM_CONTENT_TYPE);
  return new URLSearchParams(isForm === true ? text : '');
}

async function readBounded(request: Request): Promise<string | undefined> {
  if (request.body === null) {
    return '';
  }
  const reader: ReadableStreamDefaultReader<Uint8Array> = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let received = 0;
  for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
    received += chunk.value.byteLength;
    if (received > BACK_CHANNEL_BODY_LIMIT) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(chunk.value);
  }
  return new TextDecoder().decode(joined(chunks, received));
}

function refusal(status: number): Response {
  return Response.json(
    { error: 'invalid_request' },
    { status, headers: { 'cache-control': 'no-store' } },
  );
}

function methodNotAllowed(): Response {
  return new Response('method not allowed\n', {
    status: 405,
    headers: {
      allow: 'POST',
      'cache-control': 'no-store',
      'content-type': 'text/plain; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
  });
}

function joined(chunks: readonly Uint8Array[], length: number): Uint8Array {
  const whole = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    whole.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return whole;
}
