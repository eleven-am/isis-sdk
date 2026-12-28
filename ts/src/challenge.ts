import { OAuthError } from './errors.js';
import { readHeader } from './http.js';
import type { HeaderSource } from './http.js';

export const SCHEME_BEARER = 'Bearer';
export const SCHEME_DPOP = 'DPoP';

export interface ChallengeParameter {
  readonly name: string;
  readonly value: string | undefined;
}

export function formatChallenge(scheme: string, parameters: readonly ChallengeParameter[]): string {
  const rendered = parameters
    .filter((parameter) => parameter.value !== undefined && parameter.value !== '')
    .map((parameter) => `${parameter.name}="${quote(parameter.value ?? '')}"`);
  return rendered.length === 0 ? scheme : `${scheme} ${rendered.join(', ')}`;
}

function quote(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

interface Challenge {
  readonly scheme: string;
  readonly parameters: Map<string, string>;
}

export function parseChallenge(headers: HeaderSource): OAuthError | undefined {
  const line = readHeader(headers, 'www-authenticate');
  if (line === undefined) {
    return undefined;
  }
  for (const challenge of splitChallenges(line)) {
    const code = challenge.parameters.get('error');
    const scheme = challenge.scheme.toLowerCase();
    if (code === undefined || code === '') {
      continue;
    }
    if (scheme !== SCHEME_BEARER.toLowerCase() && scheme !== SCHEME_DPOP.toLowerCase()) {
      continue;
    }
    return new OAuthError(code, {
      description: challenge.parameters.get('error_description'),
      maxAgeSeconds: maxAgeOf(challenge.parameters.get('max_age')),
      acrValues: (challenge.parameters.get('acr_values') ?? '').split(/\s+/).filter(Boolean),
    });
  }
  return undefined;
}

/** The step-up fields of a parsed challenge, for an `OAuthError` that adds its own status. */
export function challengeFields(challenge: OAuthError | undefined): {
  maxAgeSeconds?: number;
  acrValues?: readonly string[];
} {
  if (challenge === undefined) {
    return {};
  }
  return {
    ...(challenge.maxAgeSeconds === undefined ? {} : { maxAgeSeconds: challenge.maxAgeSeconds }),
    acrValues: challenge.acrValues,
  };
}

function maxAgeOf(value: string | undefined): number | undefined {
  return value !== undefined && /^\d+$/.test(value) ? Number(value) : undefined;
}

function splitChallenges(line: string): Challenge[] {
  const challenges: Challenge[] = [];
  const reader = new ChallengeReader(line);
  for (let word = reader.word(); word !== ''; word = reader.word()) {
    if (reader.takes('=')) {
      challenges.at(-1)?.parameters.set(word.toLowerCase(), reader.value());
    } else {
      challenges.push({ scheme: word, parameters: new Map() });
    }
  }
  return challenges;
}

class ChallengeReader {
  readonly #text: string;
  #position = 0;

  constructor(text: string) {
    this.#text = text;
  }

  word(): string {
    this.#skip(/[\s,]/);
    const start = this.#position;
    while (this.#position < this.#text.length && !/[\s,=]/.test(this.#current())) {
      this.#position++;
    }
    return this.#text.slice(start, this.#position);
  }

  takes(character: string): boolean {
    const resume = this.#position;
    this.#skip(/\s/);
    if (this.#current() === character) {
      this.#position++;
      return true;
    }
    this.#position = resume;
    return false;
  }

  value(): string {
    this.#skip(/\s/);
    return this.#current() === '"' ? this.#quoted() : this.#token();
  }

  #quoted(): string {
    let value = '';
    this.#position++;
    while (this.#position < this.#text.length) {
      const character = this.#current();
      this.#position++;
      if (character === '"') {
        break;
      }
      if (character === '\\' && this.#position < this.#text.length) {
        value += this.#current();
        this.#position++;
      } else {
        value += character;
      }
    }
    return value;
  }

  #token(): string {
    const start = this.#position;
    while (this.#position < this.#text.length && this.#current() !== ',') {
      this.#position++;
    }
    return this.#text.slice(start, this.#position).trim();
  }

  #skip(pattern: RegExp): void {
    while (this.#position < this.#text.length && pattern.test(this.#current())) {
      this.#position++;
    }
  }

  #current(): string {
    return this.#text.charAt(this.#position);
  }
}
