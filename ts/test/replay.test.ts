import { describe, expect, test } from 'vitest';
import { ReplayCache } from '../src/replay.js';

describe('replay cache', () => {
  test('remembers a key until it expires', () => {
    const cache = new ReplayCache();
    expect(cache.remember('a', 1000, 0)).toBe(true);
    expect(cache.remember('a', 1000, 999)).toBe(false);
    expect(cache.remember('a', 2000, 1000)).toBe(true);
  });

  test('evicts expired entries before the oldest live one', () => {
    const cache = new ReplayCache(2);
    cache.remember('old', 100, 0);
    cache.remember('live', 10_000, 0);
    expect(cache.remember('new', 10_000, 500)).toBe(true);
    expect(cache.remember('live', 10_000, 500)).toBe(false);
  });

  test('evicts the oldest entry when nothing has expired', () => {
    const cache = new ReplayCache(2);
    cache.remember('first', 10_000, 0);
    cache.remember('second', 10_000, 0);
    expect(cache.remember('third', 10_000, 0)).toBe(true);
    expect(cache.remember('second', 10_000, 0)).toBe(false);
    expect(cache.remember('first', 10_000, 0)).toBe(true);
  });
});
