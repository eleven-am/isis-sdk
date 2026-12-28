import { IsisError } from './errors.js';

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** The signature of `fetch`, as a client of one protected resource carries it. */
export type ResourceFetch = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_RESPONSE_BYTES = 1 << 20;

export interface TransportSettings {
  readonly fetch: FetchLike;
  readonly timeoutMs: number;
  readonly maxResponseBytes?: number;
}

export function createTransport(settings: TransportSettings): FetchLike {
  const limit = settings.maxResponseBytes ?? MAX_RESPONSE_BYTES;
  return async (input, init) => {
    const deadline = AbortSignal.timeout(settings.timeoutMs);
    const signal = init?.signal ? AbortSignal.any([init.signal, deadline]) : deadline;
    const response = await settings.fetch(input, { ...init, signal });
    return capBody(response, limit);
  };
}

function capBody(response: Response, limit: number): Response {
  if (response.body === null) {
    return response;
  }
  const declared = Number(response.headers.get('content-length'));
  if (declared > limit) {
    void response.body.cancel();
    throw new IsisError(`isis: response of ${declared} bytes exceeds the ${limit} byte limit`);
  }
  const capped = new Response(limitedStream(response.body, limit), {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
  Object.defineProperty(capped, 'url', { value: response.url });
  return capped;
}

function limitedStream(
  source: ReadableStream<Uint8Array>,
  limit: number,
): ReadableStream<Uint8Array> {
  const reader = source.getReader();
  let received = 0;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const chunk = await reader.read();
      if (chunk.done) {
        controller.close();
        return;
      }
      received += chunk.value.byteLength;
      if (received > limit) {
        await reader.cancel();
        controller.error(new IsisError(`isis: response exceeds the ${limit} byte limit`));
        return;
      }
      controller.enqueue(chunk.value);
    },
    cancel: (reason) => reader.cancel(reason),
  });
}
