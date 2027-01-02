import { readFileSync } from 'node:fs';
import { decodeJwt, generateKeyPair } from 'jose';
import { expect, it } from 'vitest';
import {
  ApprovalActionNotEnabled,
  ApprovalConflict,
  ApprovalInvalidState,
  ApprovalOwnerRequired,
  ApprovalUnavailable,
  clientSecret,
  createIssuer,
} from '../src/index.js';
import type { ApprovalRecord } from '../src/index.js';
import { issuerFailure } from '../src/approvals/protocol.js';
import { FakeIssuer } from '../src/testing/index.js';
import { gateRequest, ORIGIN, userCaller } from './helpers.js';

const clientId = 'synthetic-resource';
const operationId = '7544170e-b15b-4bb5-b8e8-b4542c7ee53e';
const authRequestId = '91f168a4-dfe6-46ce-9782-01f7f226fd7d';
const executionId = '9668cdfa-c24c-45ea-a5a2-f20f536ff81b';
const consumeValue = 'isis_approval_fixture';

async function setup(requirePasskey?: boolean) {
  const fake = await FakeIssuer.create();
  const validUntil = new Date(fake.now().getTime() + 60_000).toISOString();
  const proofKey = await generateKeyPair('ES256', { extractable: true });
  const control = {
    requests: 0,
    actionType: 'profile.open',
    polls: 0,
    consumes: 0,
    lifetime: 30,
    authTime: Math.floor(fake.now().getTime() / 1000),
    decision: 'approved',
    method: 'passkey' as string | null,
    acr: 'phr',
    amr: ['pop', 'mfa'] as string[] | null,
    requestError: undefined as { code: string; status: number } | undefined,
    deadline: validUntil,
  };
  const proofs: string[] = [];
  let digest = '';
  let ath = '';
  const issuer = createIssuer(
    {
      issuer: fake.url,
      jwksUri: fake.url + '/.well-known/jwks.json',
      tokenEndpoint: fake.url + '/oauth2/token',
      backchannelEndpoint: fake.url + '/oauth2/backchannel-authentication',
      backchannelDeliveryModes: ['poll'],
    },
    {
      fetch: async (input, init) => {
        const request = new Request(input, init);
        if (request.method === 'GET') return fake.fetch(input, init);
        const path = new URL(request.url).pathname;
        const form = new URLSearchParams(await request.text());
        const proof = decodeJwt(request.headers.get('DPoP') ?? '');
        expect(proof.htu).toBe(request.url);
        expect(proof.htm).toBe('POST');
        expect(form.get('client_id')).toBe(clientId);
        expect(form.get('client_secret')).toBe('fixture');
        if (path === '/oauth2/backchannel-authentication') {
          control.requests++;
          expect(request.headers.get('Authorization')).toBeNull();
          expect(form.get('scope')).toBe('openid');
          expect(form.get('login_hint')).toBe('user-1');
          expect(form.get('approval_evidence')).toBeTruthy();
          expect(JSON.parse(form.get('authorization_details') ?? 'null')).toEqual([
            {
              type: 'isis_action_approval',
              action_type: control.actionType,
              operation_id: operationId,
              action_digest: digest,
              what: 'Open Shopping',
              why: 'Read one receipt',
              ...(requirePasskey ? { minimum_method: 'passkey' } : {}),
            },
          ]);
          return control.requestError
            ? Response.json(
                { error: control.requestError.code },
                { status: control.requestError.status },
              )
            : Response.json({ auth_req_id: authRequestId, expires_in: 300, interval: 5 });
        }
        if (path === '/oauth2/token') {
          control.polls++;
          expect(form.get('auth_req_id')).toBe(authRequestId);
          expect(form.get('grant_type')).toBe('urn:openid:params:grant-type:ciba');
          const id = await fake.sign('JWT', {
            ...fake.standardClaims(clientId, 60),
            sub: 'user-1',
            acr: control.acr,
            amr: control.amr,
            auth_time: control.authTime,
            [fake.url + '/claims/action-approval']: {
              request_id: authRequestId,
              decision: control.decision,
              method: control.method,
              action_digest: digest,
            },
          });
          return Response.json({
            id_token: id,
            access_token: consumeValue,
            token_type: 'DPoP',
            expires_in: control.lifetime,
          });
        }
        expect(path).toBe('/oauth2/approvals/consume');
        control.consumes++;
        expect(request.headers.get('Authorization')).toBe('DPoP ' + consumeValue);
        expect(form.get('action_digest')).toBe(digest);
        expect(form.get('execution_nonce')).toBe(operationId);
        expect(proof.ath).toBe(ath);
        proofs.push(String(proof.jti));
        if (control.consumes === 1) {
          expect(proof.nonce).toBeUndefined();
          return new Response(null, {
            status: 401,
            headers: {
              'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
              'DPoP-Nonce': 'fixture-nonce',
            },
          });
        }
        expect(proof.nonce).toBe('fixture-nonce');
        return Response.json({ execution_id: executionId, expires_at: control.deadline });
      },
    },
  );
  const client = await issuer
    .service({ clientId, auth: clientSecret('fixture'), dpopKey: proofKey })
    .approvals(requirePasskey === undefined ? undefined : { requirePasskey });
  const gate = issuer.gate(ORIGIN);
  const evidence = await fake.sign('isis-approval-evidence+jwt', {
    ...fake.standardClaims(clientId, 60),
    sub: 'user-1',
    client_id: 'agent-test',
    grant_id: 'grant-test',
  });
  const assertion = await fake.sign('isis-assertion+jwt', {
    ...fake.standardClaims(ORIGIN, 60),
    sub: 'user-1',
    subject_type: 'user',
    credential: 'oauth',
    htm: 'GET',
    htu: ORIGIN + '/',
    approval_evidence: evidence,
  });
  const caller = await gate.verify(gateRequest(assertion));
  const grant = await client.grant(caller);
  expect(grant.binding).toMatchObject({
    ownerId: 'user-1',
    assistantId: 'agent-test',
    grantId: 'grant-test',
  });
  digest = 'fixture-digest';
  const hash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(consumeValue)),
  );
  ath = Buffer.from(hash).toString('base64url');
  const draft: ApprovalRecord = {
    requestId: 'synthetic',
    operationKey: 'fixture',
    revision: 0,
    actionType: 'profile.open',
    actionVersion: '1',
    digest,
    intent: {
      initiator: grant.binding,
      operationId,
      arguments: new Uint8Array(),
      what: 'Open Shopping',
      why: 'Read one receipt',
    },
    proofKeyId: client.proofKeyId,
    stage: 'draft',
    approvalExpiryMs: Date.parse(validUntil),
  };
  return { fake, gate, client, caller, grant, draft, control, proofs, validUntil };
}

it('authenticates the original grant and completes request, poll and nonce-challenged consume', async () => {
  const { client, draft, grant, control, proofs, validUntil } = await setup();
  const ack = await client.request(draft, grant.evidence);
  expect(ack).toEqual({ authRequestId, expiresIn: 300, interval: 5 });
  const poll = await client.poll({
    ...draft,
    stage: 'polling',
    authRequestId,
    pollIntervalSeconds: 5,
    pollAfterMs: 0,
  });
  expect(poll).toEqual({ consumeToken: consumeValue, method: 'passkey' });
  const execution = await client.consume({ ...draft, stage: 'issued', consumeToken: consumeValue });
  expect(execution).toEqual({ id: executionId, expiresAtMs: Date.parse(validUntil) });
  expect(control).toMatchObject({ requests: 1, polls: 1, consumes: 2 });
  expect(new Set(proofs).size).toBe(2);
});

it('refuses fabricated callers and distinguishes a verified request with no owner evidence', async () => {
  const { fake, gate, client, caller } = await setup();
  await expect(client.grant({ ...caller })).rejects.toBeInstanceOf(ApprovalUnavailable);
  const withoutEvidence = await gate.verify(
    gateRequest(await fake.assertionFor(ORIGIN, userCaller())),
  );
  await expect(client.grant(withoutEvidence)).rejects.toBeInstanceOf(ApprovalOwnerRequired);
});

type RequestErrorVector = { name: string; code: string } & (
  | { path: 'gate'; gate_claims: Record<string, boolean>; request_sent: false }
  | { path: 'backchannel'; http_status: number; evidence_present: boolean; action_type: string }
);

const requestErrors = JSON.parse(
  readFileSync(
    new URL('../../spec/vectors/v1/approval_request_errors.json', import.meta.url),
    'utf8',
  ),
) as RequestErrorVector[];

it.each(requestErrors)('classifies $name', async (vector) => {
  const expected =
    vector.code === 'owner_required' ? ApprovalOwnerRequired : ApprovalActionNotEnabled;
  if (vector.path === 'backchannel' && !vector.evidence_present) {
    expect(issuerFailure(vector.code, vector.http_status)).toBeInstanceOf(expected);
    return;
  }
  const { fake, gate, client, draft, grant, control } = await setup();
  if (vector.path === 'gate') {
    const assertion = await fake.sign('isis-assertion+jwt', {
      ...fake.standardClaims(ORIGIN, 60),
      sub: 'user-1',
      subject_type: 'user',
      credential: 'oauth',
      htm: 'GET',
      htu: ORIGIN + '/',
      ...vector.gate_claims,
    });
    await expect(client.grant(await gate.verify(gateRequest(assertion)))).rejects.toBeInstanceOf(
      expected,
    );
    expect(control.requests > 0).toBe(vector.request_sent);
    return;
  }
  control.actionType = vector.action_type;
  control.requestError = { code: vector.code, status: vector.http_status };
  await expect(
    client.request({ ...draft, actionType: vector.action_type }, grant.evidence),
  ).rejects.toBeInstanceOf(expected);
});

it.each([{ lifetime: 0 }, { lifetime: 301 }, { authTime: 0 }, { decision: 'refused' }])(
  'refuses a poll outside the signed approval profile (%j)',
  async (override) => {
    const { client, draft, control } = await setup();
    Object.assign(control, override);
    await expect(
      client.poll({
        ...draft,
        stage: 'polling',
        authRequestId,
        pollIntervalSeconds: 5,
        pollAfterMs: 0,
      }),
    ).rejects.toBeInstanceOf(ApprovalInvalidState);
  },
);

it('maps operation conflict and refuses a consume whose expiry has passed', async () => {
  const { client, draft, grant, control } = await setup();
  control.requestError = { code: 'approval_operation_conflict', status: 409 };
  await expect(client.request(draft, grant.evidence)).rejects.toBeInstanceOf(ApprovalConflict);
  control.deadline = '1970-01-02T00:00:00Z';
  await expect(
    client.consume({ ...draft, stage: 'issued', consumeToken: consumeValue }),
  ).rejects.toMatchObject({ code: 'expired_token' });
});

type MethodVector = {
  name: string;
  method: string | null;
  acr: string;
  amr: string[] | null;
  require_passkey: boolean;
  default: boolean;
};

const methodVectors = JSON.parse(
  readFileSync(
    new URL('../../spec/vectors/v1/approval_decision_methods.json', import.meta.url),
    'utf8',
  ),
) as MethodVector[];

it.each(methodVectors)('checks the signed decision method: $name', async (vector) => {
  for (const requirePasskey of [false, true]) {
    const { client, draft, control } = await setup(requirePasskey);
    Object.assign(control, { method: vector.method, acr: vector.acr, amr: vector.amr });
    const result = client.poll({
      ...draft,
      stage: 'polling',
      authRequestId,
      pollIntervalSeconds: 5,
      pollAfterMs: 0,
    });
    if (requirePasskey ? vector.require_passkey : vector.default) {
      await expect(result).resolves.toEqual({ consumeToken: consumeValue, method: vector.method });
    } else {
      await expect(result).rejects.toBeInstanceOf(ApprovalInvalidState);
    }
  }
});

it('accepts a verified code on the default client', async () => {
  const { client, draft, control } = await setup();
  Object.assign(control, { method: 'totp', acr: '0', amr: ['otp'] });
  await expect(
    client.poll({
      ...draft,
      stage: 'polling',
      authRequestId,
      pollIntervalSeconds: 5,
      pollAfterMs: 0,
    }),
  ).resolves.toEqual({ consumeToken: consumeValue, method: 'totp' });
});

it('sends minimum_method only for an explicitly passkey-required request', async () => {
  const { client, draft, grant, control } = await setup(true);
  await client.request(draft, grant.evidence);
  expect(control.requests).toBe(1);
});
