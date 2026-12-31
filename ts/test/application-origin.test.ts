import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

import { readApplicationOrigin } from '../src/application-origin.js';

const vectors = JSON.parse(
  readFileSync(
    new URL('../../spec/vectors/v1/application_origin_lookup.json', import.meta.url),
    'utf8',
  ),
) as {
  origin: string;
  responses: { name: string; status: number; body: string; registered?: boolean }[];
};

test.each(vectors.responses)('application origin response: $name', async (entry) => {
  const operation = readApplicationOrigin(
    (url) => {
      const target = new URL(url instanceof Request ? url.url : url);
      expect(target.pathname).toBe('/api/application-origin');
      expect([...target.searchParams]).toEqual([['origin', vectors.origin]]);
      return Promise.resolve(
        new Response(entry.body, {
          status: entry.status,
          headers: { 'content-type': 'application/json' },
        }),
      );
    },
    'https://isis.example.test',
    vectors.origin,
  );
  if (entry.registered === undefined) {
    await expect(operation).rejects.toThrow();
  } else {
    await expect(operation).resolves.toBe(entry.registered);
  }
});
