import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { confirmedWithin, confirmURL } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';

interface Vectors {
  issuer: string;
  origin: string;
  return_to: string;
  now: number;
  window_seconds: number;
  cases: Array<{
    name: string;
    claims: Record<string, unknown>;
    confirmed: boolean;
    url: string | null;
  }>;
}

const vectors = JSON.parse(
  readFileSync(new URL('../../spec/vectors/v1/gate_confirmation.json', import.meta.url), 'utf8'),
) as Vectors;

const origins = JSON.parse(
  readFileSync(
    new URL('../../spec/vectors/v1/gate_confirmation_origins.json', import.meta.url),
    'utf8',
  ),
) as Vectors['cases'];

test.each([...vectors.cases, ...origins])('verified gate confirmation: $name', async (entry) => {
  const fake = await FakeIssuer.create();
  const gate = (await fake.connect()).gate(vectors.origin);
  const target = vectors.origin + '/';
  const signed = await fake.standardAssertion({
    type: 'isis-assertion+jwt',
    audience: vectors.origin,
    claims: { sub: 'subject', htm: 'GET', htu: target, ...entry.claims },
  });
  const caller = await gate.verify(
    new Request(target, { headers: { 'X-Isis-Assertion': signed } }),
  );
  expect(confirmedWithin(caller, vectors.window_seconds * 1000, new Date(vectors.now * 1000))).toBe(
    entry.confirmed,
  );
  expect(confirmURL(caller, vectors.return_to)).toBe(
    entry.url?.replace(vectors.issuer, String(caller.claims.iss)),
  );
});
