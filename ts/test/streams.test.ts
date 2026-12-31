import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { clientSecret, createIssuer, validStreamId, validStreamNamespace } from '../src/index.js';

const resource = 'https://streams.maix.ovh';
const recipient = 'c3b4ced8-ecdc-4dec-8929-b04a951214dc';
const tokenType = 'https://isis.maix.ovh/token-types/isis-stream-read';

test('validates the shared Streams identifier grammar', () => {
  const fixtures = JSON.parse(
    readFileSync(new URL('../../spec/vectors/v1/streams_ids.json', import.meta.url), 'utf8'),
  ) as Record<string, { valid: string[]; invalid: string[] }>;
  for (const [name, validate] of [
    ['namespace', validStreamNamespace],
    ['stream_id', validStreamId],
  ] as const) {
    const examples = fixtures[name];
    if (!examples) throw new Error(`Missing ${name} vectors`);
    for (const value of examples.valid) expect(validate(value), value).toBe(true);
    for (const value of examples.invalid) expect(validate(value), value).toBe(false);
  }
});

test('requests the exact Streams read ticket without putting it into ordinary tokens', async () => {
  let form = new URLSearchParams();
  let type = tokenType;
  const issuer = createIssuer(
    {
      issuer: 'https://isis.example.test',
      jwksUri: 'https://isis.example.test/keys',
      tokenEndpoint: 'https://isis.example.test/token',
    },
    {
      fetch: async (input, init) => {
        const request = new Request(input, init);
        expect(request.headers.get('authorization')).toMatch(/^Basic /);
        form = new URLSearchParams(await request.text());
        return Response.json({ access_token: 'ticket', token_type: type, expires_in: 900 });
      },
    },
  );
  const service = issuer.service({
    clientId: 'svc_foreign-fixture',
    auth: clientSecret('fixture'),
  });
  await expect(service.streamTicket(resource, 'readable/feed', recipient)).resolves.toMatchObject({
    value: 'ticket',
  });
  expect(form.get('grant_type')).toBe('client_credentials');
  expect(form.get('resource')).toBe(resource);
  expect(form.get('scope')).toBeNull();
  expect(JSON.parse(form.get('authorization_details') ?? 'null')).toEqual([
    { type: 'isis_stream_read', stream_id: 'readable/feed', recipient },
  ]);
  await expect(service.tokenSource(resource).token()).rejects.toMatchObject({
    code: 'invalid_response',
  });
  type = 'Bearer';
  await expect(service.streamTicket(resource, 'readable/feed', recipient)).rejects.toMatchObject({
    code: 'invalid_response',
  });
});

test.each([
  { expires_in: 0 },
  { expires_in: 3601 },
  { expires_in: '900' },
  { token_type: tokenType.toUpperCase() },
  { refresh_token: '' },
  { refresh_token: null },
])('refuses a response outside the exact Streams profile (%j)', async (override) => {
  const issuer = createIssuer(
    {
      issuer: 'https://isis.example.test',
      jwksUri: 'https://isis.example.test/keys',
      tokenEndpoint: 'https://isis.example.test/token',
    },
    {
      fetch: () =>
        Promise.resolve(
          Response.json({
            access_token: 'ticket',
            token_type: tokenType,
            expires_in: 900,
            ...override,
          }),
        ),
    },
  );
  const service = issuer.service({ clientId: 'svc_fixture', auth: clientSecret('fixture') });
  await expect(service.streamTicket(resource, 'readable/feed', recipient)).rejects.toMatchObject({
    code: 'invalid_response',
  });
});
