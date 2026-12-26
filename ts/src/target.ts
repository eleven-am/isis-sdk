const UNRESERVED = /[A-Za-z0-9\-._~]/;
const PATH_PUNCTUATION = "!$&'()*+,;=:@/";
const NON_ASCII = /[\u0080-\uFFFF]/;
const HEX_PAIR = /^[0-9a-fA-F]{2}$/;
const URL_PARTS = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)/;

export function normalizedTarget(raw: string): string {
  const parts = URL_PARTS.exec(raw);
  if (parts === null) {
    return '';
  }
  const scheme = asciiLower(parts[1] ?? '');
  const authority = normalizedAuthority(scheme, parts[2] ?? '');
  const path = normalizedPath(parts[3] ?? '');
  return authority === undefined || path === undefined ? '' : `${scheme}://${authority}${path}`;
}

function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function normalizedAuthority(scheme: string, authority: string): string | undefined {
  const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
  const portStart = portSeparator(hostPort);
  const host = asciiLower(portStart === -1 ? hostPort : hostPort.slice(0, portStart));
  const port = portStart === -1 ? '' : hostPort.slice(portStart + 1);
  if (host === '' || host.includes('%') || NON_ASCII.test(host)) {
    return undefined;
  }
  const defaultPort = scheme === 'http' ? '80' : '443';
  return port === '' || port === defaultPort ? host : `${host}:${port}`;
}

function portSeparator(hostPort: string): number {
  if (!hostPort.startsWith('[')) {
    return hostPort.lastIndexOf(':');
  }
  return hostPort.indexOf(':', Math.max(hostPort.indexOf(']'), 0));
}

// Check decoded segments before restoring the mount.
export function mountedPath(prefix: string, path: string): string | undefined {
  if (prefix === '') return path;
  if (path === '/') return prefix;
  if (!path.startsWith('/')) return undefined;
  const escaped = normalizedEscapes(path);
  if (escaped === undefined || escaped.split('/').some((part) => part === '.' || part === '..')) {
    return undefined;
  }
  return prefix + escaped;
}

function normalizedPath(raw: string): string | undefined {
  const escaped = normalizedEscapes(raw);
  if (escaped === undefined) {
    return undefined;
  }
  const path = removeDotSegments(escaped);
  return path === '' ? '/' : path;
}

function normalizedEscapes(path: string): string | undefined {
  const encoder = new TextEncoder();
  let normalized = '';
  for (let index = 0; index < path.length;) {
    if (path[index] === '%') {
      const hex = path.slice(index + 1, index + 3);
      if (!HEX_PAIR.test(hex)) {
        return undefined;
      }
      normalized += pathByte(Number.parseInt(hex, 16), true);
      index += 3;
      continue;
    }
    const character = String.fromCodePoint(path.codePointAt(index) ?? 0);
    for (const byte of encoder.encode(character)) {
      normalized += pathByte(byte, false);
    }
    index += character.length;
  }
  return normalized;
}

function pathByte(byte: number, wasEscaped: boolean): string {
  const character = String.fromCharCode(byte);
  if (
    byte < 0x80 &&
    (UNRESERVED.test(character) || (!wasEscaped && PATH_PUNCTUATION.includes(character)))
  ) {
    return character;
  }
  return `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
}

function removeDotSegments(path: string): string {
  if (path === '') {
    return '';
  }
  const segments = path.split('/').slice(1);
  const resolved: string[] = [];
  segments.forEach((segment, index) => {
    if (segment !== '.' && segment !== '..') {
      resolved.push(segment);
      return;
    }
    if (segment === '..') {
      resolved.pop();
    }
    if (index === segments.length - 1) {
      resolved.push('');
    }
  });
  return `/${resolved.join('/')}`;
}
