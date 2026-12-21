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

function headersOf(source: HeaderSource): Headers | HeaderMap {
  if (source instanceof Headers) {
    return source;
  }
  if ('headers' in source && source.headers instanceof Headers) {
    return source.headers;
  }
  return source as HeaderMap;
}

export interface Refusal {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

const STATUS_TEXT: Readonly<Record<number, string>> = {
  401: 'Unauthorized',
  403: 'Forbidden',
  503: 'Service Unavailable',
};

export function statusRefusal(status: number, headers: Record<string, string> = {}): Refusal {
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
  return new Response(refusal.body, { status: refusal.status, headers: refusal.headers });
}
