import { describe, expect, test } from 'vitest';
import { canonicalOrigin, InvalidTokenError } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import { userCaller } from './helpers.js';
import { readVectors } from './vectors.js';

interface BindingVector {
  readonly origin: string;
  readonly method: string;
  readonly request_target: string;
  readonly htm: string;
  readonly htu: string;
}

async function gateFor(origin: string) {
  const fake = await FakeIssuer.create();
  return { fake, gate: (await fake.connect()).gate(origin) };
}

describe('binding vectors', () => {
  test.each(readVectors<BindingVector>('assertion_binding.json'))(
    '$method $origin$request_target',
    async (entry) => {
      const { fake, gate } = await gateFor(entry.origin);
      const assertion = await fake.assertionBoundTo(canonicalOrigin(entry.origin), userCaller(), {
        method: entry.htm,
        url: entry.htu,
      });
      const caller = await gate.verify({
        headers: { 'x-isis-assertion': assertion },
        method: entry.method,
        url: entry.request_target,
      });
      expect(caller.subject).toBe('user-1');
    },
  );

  test('the method is compared case-sensitively', async () => {
    const origin = 'https://photos.example.test';
    const { fake, gate } = await gateFor(origin);
    const assertion = await fake.assertionBoundTo(origin, userCaller(), {
      method: 'GET',
      url: `${origin}/library`,
    });
    await expect(
      gate.verify({ headers: { 'x-isis-assertion': assertion }, method: 'get', url: '/library' }),
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });
});
