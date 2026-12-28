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

/**
 * The request headers a path varies on when its answer depends on the credential the request
 * carries.
 */
const VARY_ON_CREDENTIALS = ['Cookie', 'Authorization'] as const;

/**
 * The name of a non-empty header listed in `names`, compared in lower case with underscores read
 * as hyphens.
 */
export function headerNamed(source: HeaderSource, names: ReadonlySet<string>): string | undefined {
  const headers = headersOf(source);
  const pairs: Iterable<[string, unknown]> =
    headers instanceof Headers ? headers.entries() : Object.entries(headers);
  for (const [key, value] of pairs) {
    const name = key.toLowerCase().replaceAll('_', '-');
    const values = Array.isArray(value) ? (value as unknown[]) : [value];
    if (names.has(name) && values.some((line) => typeof line === 'string' && line !== '')) {
      return name;
    }
  }
  return undefined;
}

/**
 * A `Vary` value that lists everything `lines` list plus the credential headers, once each. `*`
 * already varies on everything and is kept as it is.
 */
export function varyOnCredentials(lines: readonly string[]): string {
  const tokens = lines
    .flatMap((line) => line.split(','))
    .map((token) => token.trim())
    .filter((token) => token !== '');
  if (tokens.includes('*')) {
    return tokens.join(', ');
  }
  for (const name of VARY_ON_CREDENTIALS) {
    if (!tokens.some((token) => token.toLowerCase() === name.toLowerCase())) {
      tokens.push(name);
    }
  }
  return tokens.join(', ');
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
