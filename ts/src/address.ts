import { IsisError } from './errors.js';

export interface Address {
  readonly origin: string;
  readonly path: string;
  readonly canonical: string;
}

const AUTHORITY_END = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i;

export function parseAddress(raw: string): Address | undefined {
  let location: URL;
  try {
    location = new URL(raw);
  } catch {
    return undefined;
  }
  const authority = AUTHORITY_END.exec(raw);
  if (location.host === '' || authority === null) {
    return undefined;
  }
  const scheme = location.protocol.slice(0, -1).toLowerCase();
  const origin = `${scheme}://${location.host.toLowerCase()}`;
  const path = raw.slice(authority[0].length).startsWith('/') ? location.pathname : '';
  return { origin, path, canonical: origin + path };
}

/**
 * Returns `raw` as the origin isis compares: `scheme://host[:port]` with scheme and host lower-cased,
 * the default port dropped and no path. A value that is not an absolute URL, such as the `null`
 * origin, comes back with only its trailing slashes removed.
 */
export function canonicalOrigin(raw: string): string {
  const trimmed = raw.replace(/\/+$/, '');
  return parseAddress(trimmed)?.origin ?? trimmed;
}

/** Like `canonicalOrigin`, but keeps the path as written. */
export function canonicalAddress(raw: string): string {
  const trimmed = raw.replace(/\/+$/, '');
  return parseAddress(trimmed)?.canonical ?? trimmed;
}

/**
 * Throws an `IsisError` unless `raw` is `null` or an absolute http(s) origin: no user information,
 * path, query or fragment, apart from one trailing slash.
 */
export function assertOrigin(raw: string): void {
  if (raw === 'null') {
    return;
  }
  const origin = parseOrigin(raw.endsWith('/') ? raw.slice(0, -1) : raw);
  if (origin === undefined) {
    throw new IsisError(
      `isis: sessionOrigins entry "${raw}" is not an origin such as https://app.example.com`,
    );
  }
}

function parseOrigin(raw: string): URL | undefined {
  let location: URL;
  try {
    location = new URL(raw);
  } catch {
    return undefined;
  }
  const bare = /^https?:\/\/[^/?#@]+$/i.test(raw);
  return bare && location.host !== '' ? location : undefined;
}
