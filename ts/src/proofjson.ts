import { base64url } from 'jose';

const MAX_JSON_DEPTH = 16;

const JSON_TOKEN = /"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s"{}[\],:]+/g;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

interface MemberScope {
  readonly names: Set<string> | undefined;
  expectName: boolean;
}

export function decodeCanonicalBase64Url(text: string): Uint8Array | undefined {
  try {
    const decoded = base64url.decode(text);
    return base64url.encode(decoded) === text ? decoded : undefined;
  } catch {
    return undefined;
  }
}

export function parseStrictObject(bytes: Uint8Array): Record<string, unknown> | undefined {
  let decoded: unknown;
  try {
    const text = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true }).decode(bytes);
    if (violatesStructure(text)) {
      return undefined;
    }
    decoded = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (
    typeof decoded !== 'object' ||
    decoded === null ||
    Array.isArray(decoded) ||
    hasInvalidValue(decoded)
  ) {
    return undefined;
  }
  return decoded as Record<string, unknown>;
}

function hasInvalidValue(value: unknown): boolean {
  if (typeof value === 'string') {
    return LONE_SURROGATE.test(value);
  }
  if (typeof value === 'number') {
    return !Number.isFinite(value);
  }
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  return Object.entries(value).some(
    ([name, member]) => LONE_SURROGATE.test(name) || hasInvalidValue(member),
  );
}

function violatesStructure(text: string): boolean {
  const scopes: MemberScope[] = [];
  const completeValue = () => {
    const scope = scopes.at(-1);
    if (scope?.names !== undefined) {
      scope.expectName = true;
    }
  };
  for (const [token] of text.matchAll(JSON_TOKEN)) {
    const scope = scopes.at(-1);
    switch (token) {
      case '{':
      case '[':
        if (scopes.length >= MAX_JSON_DEPTH) {
          return true;
        }
        scopes.push(
          token === '{'
            ? { names: new Set(), expectName: true }
            : { names: undefined, expectName: false },
        );
        break;
      case '}':
      case ']':
        scopes.pop();
        completeValue();
        break;
      case ',':
      case ':':
        break;
      default:
        if (scope?.names === undefined || !scope.expectName) {
          completeValue();
          break;
        }
        {
          const name = JSON.parse(token) as string;
          if (scope.names.has(name)) {
            return true;
          }
          scope.names.add(name);
          scope.expectName = false;
        }
    }
  }
  return false;
}
