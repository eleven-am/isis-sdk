export type HeaderMap = Readonly<Record<string, string | readonly string[] | undefined>>;
export type HeaderSource = Headers | HeaderMap | { readonly headers: Headers };

export function readHeader(source: HeaderSource, name: string): string | undefined {
  const headers = headersOf(source);
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) {
      return Array.isArray(value) ? value.join(', ') : (value as string | undefined);
    }
  }
  return undefined;
}

/** The `Vary` value of a path whose answer depends on the credential the request carries. */
export const VARY_ON_CREDENTIALS = 'Cookie, Authorization';

/** The name of a non-empty header whose lower-case name, with underscores read as hyphens, starts with `prefix`. */
export function headerWithPrefix(source: HeaderSource, prefix: string): string | undefined {
  const headers = headersOf(source);
  const pairs: Iterable<[string, unknown]> =
    headers instanceof Headers ? headers.entries() : Object.entries(headers);
  for (const [key, value] of pairs) {
    const name = key.toLowerCase().replaceAll('_', '-');
    const values = Array.isArray(value) ? (value as unknown[]) : [value];
    if (name.startsWith(prefix) && values.some((line) => typeof line === 'string' && line !== '')) {
      return name;
    }
  }
  return undefined;
}

function headersOf(source: HeaderSource): Headers | HeaderMap {
  if (source instanceof Headers) {
    return source;
  }
  if ('headers' in source && source.headers instanceof Headers) {
    return source.headers;
  }
  return source as HeaderMap;
}

export type ResponseHeaders = Readonly<Record<string, string | string[]>>;

export interface Refusal {
  readonly status: number;
  readonly headers: ResponseHeaders;
  readonly body: string;
}

export interface ResourceRequest {
  readonly headers: Headers | HeaderMap;
  readonly method: string;
  readonly url: string;
}

const STATUS_TEXT: Readonly<Record<number, string>> = {
  401: 'Unauthorized',
  403: 'Forbidden',
  503: 'Service Unavailable',
};

export function statusRefusal(status: number, headers: ResponseHeaders = {}): Refusal {
  return {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
    body: `${STATUS_TEXT[status] ?? String(status)}\n`,
  };
}

export function refusalResponse(refusal: Refusal): Response {
  const headers = new Headers();
  for (const [name, value] of Object.entries(refusal.headers)) {
    for (const line of Array.isArray(value) ? value : [value]) {
      headers.append(name, line);
    }
  }
  return new Response(refusal.body, { status: refusal.status, headers });
}

/** The path of a request URL, absolute or origin-form, without its query or fragment. */
export function requestPath(url: string): string {
  const target = url.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/, '');
  return target.replace(/[?#].*$/s, '');
}
