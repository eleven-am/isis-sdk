import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const VECTOR_ISSUER = 'https://auth.example.test';

export interface VectorVerify {
  readonly iss: string;
  readonly aud: string;
  readonly typ: string;
  readonly alg: string;
  readonly at: string;
}

export interface Vector {
  readonly name: string;
  readonly token: string;
  readonly verify: VectorVerify;
  readonly expected_claims?: Record<string, unknown>;
  readonly failure?: string;
}

export interface VectorCaller {
  readonly name: string;
  readonly audience: string;
  readonly claims: Record<string, unknown>;
}

const VECTOR_DIRECTORY = join(import.meta.dirname, '..', '..', 'spec', 'vectors', 'v1');

export function decodeVectors<T>(raw: string): T[] {
  const decoded = JSON.parse(raw) as T[];
  if (!Array.isArray(decoded) || decoded.length === 0) {
    throw new Error('the vector file has no entries');
  }
  return decoded;
}

export function readVectors<T>(name: string): T[] {
  return decodeVectors<T>(readFileSync(join(VECTOR_DIRECTORY, name), 'utf8'));
}

export function readKeySet(): string {
  return readFileSync(join(VECTOR_DIRECTORY, 'jwks.json'), 'utf8');
}

export interface AnonymousCase {
  readonly name: string;
  readonly headers: Record<string, string>;
  readonly method: string;
  readonly url: string;
  readonly expect: 'anonymous' | 'reject';
}

export interface AnonymousVectors {
  readonly identity_header_names: string[];
  readonly optional_cases: AnonymousCase[];
}

export function readAnonymousVectors(): AnonymousVectors {
  return JSON.parse(
    readFileSync(join(VECTOR_DIRECTORY, 'anonymous.json'), 'utf8'),
  ) as AnonymousVectors;
}
