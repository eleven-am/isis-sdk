import { describe, expect, test } from 'vitest';
import { ReplayCache } from '../src/replay.js';

describe('replay cache', () => {
  test('remembers a key until it expires', () => {
    const cache = new ReplayCache();
    expect(cache.remember('a', 1000, 0)).toBe(true);
    expect(cache.remember('a', 1000, 999)).toBe(false);
    expect(cache.remember('a', 2000, 1000)).toBe(true);
  });

  test('refuses a new key when full and keeps every live entry', () => {
    const cache = new ReplayCache(2);
    cache.remember('short', 100, 0);
    cache.remember('long', 10_000, 0);
    expect(() => cache.remember('overflow', 10_000, 0)).toThrow(/full/);
    expect(cache.remember('long', 10_000, 0)).toBe(false);
    expect(cache.remember('after', 10_000, 500)).toBe(true);
  });

  test('sweeps expired entries behind a live head', () => {
    const cache = new ReplayCache(3);
    cache.remember('long', 100_000, 0);
    cache.remember('short', 100, 0);
    cache.remember('medium', 50_000, 0);
    expect(() => cache.remember('early', 100_000, 0)).toThrow(/full/);
    expect(cache.remember('replacement', 90_000, 500)).toBe(true);
    expect(cache.remember('long', 100_000, 500)).toBe(false);
    expect(cache.remember('next', 100_000, 60_000)).toBe(true);
  });
});
