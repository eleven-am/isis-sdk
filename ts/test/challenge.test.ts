import { describe, expect, test } from 'vitest';
import { parseChallenge } from '../src/index.js';
import { WANT_METADATA } from './helpers.js';

describe('challenge', () => {
  test('parse challenge reads step-up requirements', () => {
    const headers = new Headers();
    headers.append('www-authenticate', 'Basic realm="x"');
    headers.append(
      'www-authenticate',
      `Bearer error="insufficient_user_authentication", error_description="A fresh sign-in, please", max_age="300", acr_values="phr other", ${WANT_METADATA}`,
    );
    const failure = parseChallenge(headers);
    expect(failure).toMatchObject({
      code: 'insufficient_user_authentication',
      description: 'A fresh sign-in, please',
      maxAgeSeconds: 300,
      acrValues: ['phr', 'other'],
    });
  });

  test('an absent challenge parses to undefined', () => {
    expect(parseChallenge(new Headers())).toBeUndefined();
    expect(parseChallenge({ 'www-authenticate': 'Basic realm="x"' })).toBeUndefined();
  });

  test('a DPoP challenge and a plain header map parse too', () => {
    const failure = parseChallenge({ 'WWW-Authenticate': ['DPoP error="use_dpop_nonce"'] });
    expect(failure?.code).toBe('use_dpop_nonce');
    expect(failure?.acrValues).toEqual([]);
    expect(failure?.maxAgeSeconds).toBeUndefined();
  });

  test('quoted values keep escaped quotes and commas', () => {
    const failure = parseChallenge(
      new Headers({
        'www-authenticate': 'Bearer error="invalid_token", error_description="say \\"hi\\", twice"',
      }),
    );
    expect(failure?.description).toBe('say "hi", twice');
  });

  test('a negative or non numeric max_age is ignored', () => {
    for (const maxAge of ['-5', 'soon']) {
      const failure = parseChallenge(
        new Headers({ 'www-authenticate': `Bearer error="e", max_age="${maxAge}"` }),
      );
      expect(failure?.maxAgeSeconds).toBeUndefined();
    }
  });
});
