import { InvalidTokenError } from './errors.js';

export type ClaimPath = readonly string[];

export function groupsAt(
  claims: Readonly<Record<string, unknown>>,
  path: ClaimPath,
  acceptsSingle: boolean,
): string[] {
  let node: unknown = claims;
  for (const [depth, segment] of path.entries()) {
    if (!isObject(node)) {
      throw malformed(path.slice(0, depth), 'is not an object');
    }
    node = Object.hasOwn(node, segment) ? node[segment] : undefined;
    if (node === undefined || node === null) {
      return [];
    }
  }
  if (acceptsSingle && typeof node === 'string') {
    return [node];
  }
  if (!Array.isArray(node) || !node.every((member) => typeof member === 'string')) {
    throw malformed(path, 'must be a list of strings');
  }
  return [...node];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function malformed(path: ClaimPath, problem: string): InvalidTokenError {
  return new InvalidTokenError('malformed', `${path.join('.')} ${problem}`);
}
