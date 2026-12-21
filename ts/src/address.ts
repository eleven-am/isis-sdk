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

export function canonicalOrigin(raw: string): string {
  const trimmed = raw.replace(/\/+$/, '');
  return parseAddress(trimmed)?.canonical ?? trimmed;
}
