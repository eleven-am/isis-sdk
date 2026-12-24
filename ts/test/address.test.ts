import { describe, expect, test } from 'vitest';
import { canonicalOrigin } from '../src/index.js';

describe('canonicalOrigin', () => {
  test('returns scheme, host and non-default port in lower case, without a path', () => {
    expect(canonicalOrigin('HTTPS://App.Example.com:443/')).toBe('https://app.example.com');
    expect(canonicalOrigin('http://app.example.com:8080')).toBe('http://app.example.com:8080');
    expect(canonicalOrigin('https://a.example/x/y')).toBe('https://a.example');
    expect(canonicalOrigin('null')).toBe('null');
  });
});
