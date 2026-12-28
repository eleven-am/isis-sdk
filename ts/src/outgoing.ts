import * as oauth from 'oauth4webapi';

/** A request read once from the arguments of a `fetch` call, ready to be sent more than once. */
export interface Outgoing {
  readonly url: URL;
  readonly method: string;
  readonly headers: Headers;
  readonly body: oauth.ProtectedResourceRequestBody;
  readonly signal: AbortSignal | undefined;
  readonly replayable: boolean;
}

/** Reads the arguments of a `fetch` call into an `Outgoing`, buffering a body so it can be replayed. */
export async function outgoingOf(
  input: string | URL | Request,
  init?: RequestInit,
): Promise<Outgoing> {
  const request = input instanceof Request ? input : undefined;
  const headers = new Headers(init?.headers ?? request?.headers);
  const body = await bodyOf(init?.body, request, headers);
  return {
    url: new URL(targetOf(input)),
    method: (init?.method ?? request?.method ?? 'GET').toUpperCase(),
    headers,
    body: body.value,
    signal: init?.signal ?? request?.signal,
    replayable: body.replayable,
  };
}

function targetOf(input: string | URL | Request): string {
  if (input instanceof Request) {
    return input.url;
  }
  return input instanceof URL ? input.href : input;
}

interface Body {
  readonly value: oauth.ProtectedResourceRequestBody;
  readonly replayable: boolean;
}

async function bodyOf(
  supplied: RequestInit['body'],
  request: Request | undefined,
  headers: Headers,
): Promise<Body> {
  if (supplied === undefined && request !== undefined) {
    return request.body === null
      ? { value: null, replayable: true }
      : { value: await request.clone().arrayBuffer(), replayable: true };
  }
  if (supplied === undefined || supplied === null) {
    return { value: null, replayable: true };
  }
  if (typeof supplied === 'string' || supplied instanceof URLSearchParams) {
    return { value: supplied, replayable: true };
  }
  if (supplied instanceof ArrayBuffer || supplied instanceof Uint8Array) {
    return { value: supplied, replayable: true };
  }
  if (supplied instanceof ReadableStream) {
    return { value: supplied, replayable: false };
  }
  const serialised = new Response(supplied);
  const contentType = serialised.headers.get('content-type');
  if (contentType !== null && !headers.has('content-type')) {
    headers.set('content-type', contentType);
  }
  return { value: await serialised.arrayBuffer(), replayable: true };
}
