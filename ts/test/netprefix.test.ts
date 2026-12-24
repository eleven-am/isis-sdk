import { describe, expect, test } from 'vitest';
import { IsisError } from '../src/errors.js';
import { parsePrefix, prefixesContain } from '../src/netprefix.js';

describe('parsePrefix', () => {
  test.each(['10.0.0.0/8', 'fd00::/8', '0.0.0.0/0', '::1.2.3.4/128', '1::2.3.4.5/64'])(
    'accepts %s',
    (text) => {
      expect(() => parsePrefix(text)).not.toThrow();
    },
  );

  test.each([
    '010.0.0.0/8',
    '10.00.0.0/8',
    '10.0.0.0/08',
    '10.0.0.0/008',
    '1.2.3.4::5/64',
    '1.2.3.4:1::/64',
    '10.0.0.0',
    '10.0.0.0/33',
  ])('rejects %s', (text) => {
    expect(() => parsePrefix(text)).toThrow(IsisError);
  });
});

describe('prefixesContain', () => {
  const prefixes = [parsePrefix('10.0.0.0/8'), parsePrefix('fd00::/8')];

  test.each(['10.1.2.3', '10.1.2.3:80', '[fd00::1]:80', 'fd00::1'])('admits %s', (peer) => {
    expect(prefixesContain(prefixes, peer)).toBe(true);
  });

  test.each(['[fd00::1]', '010.1.2.3', '[fd00::1]x', '1.2.3.4::5'])('refuses %s', (peer) => {
    expect(prefixesContain(prefixes, peer)).toBe(false);
  });
});
