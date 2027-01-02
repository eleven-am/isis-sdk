/** Isis CIBA over the existing OAuth request and DPoP transport. */
import * as oauth from 'oauth4webapi';
import type { Caller, Claims } from '../caller.js';
import { approvalClientAuth } from '../clientauth.js';
import type { ClientAuth } from '../clientauth.js';
import { isVerifiedApprovalCaller } from '../gate.js';
import type { Issuer } from '../issuer.js';
import { TypedVerifier } from '../jwt.js';
import { oauthClient, requestOptions } from '../oauth.js';
import { sameBinding } from './model.js';
import {
  ApprovalInvalidState,
  ApprovalActionNotEnabled,
  ApprovalOwnerRequired,
  ApprovalUnavailable,
  approvedDecision,
  boundedSeconds,
  issuerFailure,
  minLifetimeSeconds,
  passkeyACR,
  pollSeconds,
  retryAfterSeconds,
  tokenPath,
  tokenPrefix,
} from './protocol.js';
import type {
  ApprovalBinding,
  ApprovalMethod,
  ApprovalExecution,
  ApprovalRecord,
  ApprovalTransport,
  IssuedState,
  PollState,
} from './model.js';

const startPath = '/oauth2/backchannel-authentication';
const consumePath = '/oauth2/approvals/consume';

interface Credential {
  readonly clientId: string;
  readonly auth: ClientAuth;
}

/** Verified original grant and short-lived evidence from a signed gate assertion. */
export interface ApprovalGrant {
  readonly binding: ApprovalBinding;
  readonly evidence: string;
}

/** Optionally require a passkey. Otherwise accept any supported verified method. */
export interface ApprovalClientOptions {
  readonly requirePasskey?: boolean;
}

/** One confidential CIBA transport bound to the same persistent DPoP key for all requests. */
export class ApprovalClient implements ApprovalTransport {
  readonly proofKeyId: string;
  readonly #issuer: Issuer;
  readonly #credential: Credential;
  readonly #dpop: oauth.DPoPHandle;
  readonly #root: string;
  readonly #requirePasskey: boolean;

  private constructor(
    issuer: Issuer,
    credential: Credential,
    dpop: oauth.DPoPHandle,
    proofKeyId: string,
    requirePasskey: boolean,
  ) {
    this.#issuer = issuer;
    this.#credential = credential;
    this.#dpop = dpop;
    this.proofKeyId = proofKeyId;
    this.#requirePasskey = requirePasskey;
    this.#root = issuer.url.replace(/\/$/u, '');
  }

  /** Requires Isis Core Poll discovery and only the issuer's fixed approval endpoints. */
  static async create(
    issuer: Issuer,
    credential: Credential,
    dpop: oauth.DPoPHandle,
    options: ApprovalClientOptions = {},
  ): Promise<ApprovalClient> {
    const root = issuer.url.replace(/\/$/u, '');
    if (
      issuer.profile.name !== 'isis' ||
      issuer.metadata.backchannel_authentication_endpoint !== root + startPath ||
      issuer.metadata.token_endpoint !== root + tokenPath ||
      !issuer.metadata.backchannel_token_delivery_modes_supported?.includes('poll')
    ) {
      throw invalidApproval();
    }
    return new ApprovalClient(
      issuer,
      credential,
      dpop,
      await dpop.calculateThumbprint(),
      passkeyOption(options.requirePasskey),
    );
  }

  /** Extracts approval evidence only from a successfully verified Isis gate request. */
  async grant(caller: Caller): Promise<ApprovalGrant> {
    if (!isVerifiedApprovalCaller(caller) || caller.claims.iss !== this.#issuer.url) {
      throw new ApprovalUnavailable('isis approvals: request unavailable');
    }
    const raw = caller.claims.approval_evidence;
    if (!nonEmpty(raw)) {
      if (caller.claims.approval_action_not_enabled === true)
        throw new ApprovalActionNotEnabled('isis approvals: action not enabled');
      throw new ApprovalOwnerRequired('isis approvals: owner required');
    }
    try {
      const binding = await this.#verifyEvidence(raw);
      if (binding.ownerId !== caller.claims.sub) throw invalidApproval();
      return { binding, evidence: raw };
    } catch (cause) {
      throw new ApprovalUnavailable('isis approvals: request unavailable', { cause });
    }
  }

  /** Returns the same clock used to check issuer artifacts. */
  approvalNow(): number {
    return this.#issuer.now().getTime();
  }

  async #verifyEvidence(raw: string): Promise<ApprovalBinding> {
    const claims = await this.#verify(raw, 'isis-approval-evidence+jwt');
    if (!nonEmpty(claims.sub) || !nonEmpty(claims.client_id) || !nonEmpty(claims.grant_id)) {
      throw invalidApproval();
    }
    return {
      issuer: this.#issuer.url,
      resourceClientId: this.#credential.clientId,
      ownerId: claims.sub,
      assistantId: claims.client_id,
      grantId: claims.grant_id,
    };
  }

  /** Authenticates and submits one immutable CIBA approval request. */
  async request(record: ApprovalRecord, evidence: string) {
    const binding = await this.#verifyEvidence(evidence);
    if (!sameBinding(binding, record.intent.initiator))
      throw new ApprovalUnavailable('isis approvals: request unavailable');
    const details = {
      type: 'isis_action_approval',
      action_type: record.actionType,
      operation_id: record.intent.operationId,
      action_digest: record.digest,
      what: record.intent.what,
      why: record.intent.why,
      preview: record.intent.preview,
      minimum_method: this.#requirePasskey ? 'passkey' : undefined,
    };
    const endpoint = this.#root + startPath;
    const reply = await this.#post(record, () =>
      oauth.pushedAuthorizationRequest(
        { ...this.#issuer.metadata, pushed_authorization_request_endpoint: endpoint },
        oauthClient(this.#credential.clientId, this.#issuer),
        approvalClientAuth(this.#credential.auth, endpoint),
        new URLSearchParams({
          scope: 'openid',
          login_hint: binding.ownerId,
          approval_evidence: evidence,
          authorization_details: JSON.stringify([details]),
        }),
        { ...requestOptions(this.#issuer), DPoP: this.#dpop },
      ),
    );
    if (reply.status !== 200) throw issuerFailure(reply.code, reply.status);
    const { auth_req_id, expires_in, interval } = reply.body;
    if (
      !nonEmpty(auth_req_id) ||
      !boundedSeconds(expires_in, minLifetimeSeconds) ||
      !boundedSeconds(interval, pollSeconds)
    ) {
      throw invalidApproval();
    }
    return { authRequestId: auth_req_id, expiresIn: expires_in, interval };
  }

  /** Checks CIBA and validates the signed identity and action before exposing a consume token. */
  async poll(record: ApprovalRecord & PollState) {
    if (!record.authRequestId) throw invalidApproval();
    const endpoint = this.#root + tokenPath;
    const reply = await this.#post(record, () =>
      oauth.backchannelAuthenticationGrantRequest(
        this.#issuer.metadata,
        oauthClient(this.#credential.clientId, this.#issuer),
        approvalClientAuth(this.#credential.auth, endpoint),
        record.authRequestId,
        { ...requestOptions(this.#issuer), DPoP: this.#dpop },
      ),
    );
    const body = reply.body;
    if (reply.status !== 200) {
      const retry =
        reply.status === 503 && reply.code === 'temporarily_unavailable'
          ? retryAfterSeconds(reply.retryAfter, this.approvalNow())
          : 0;
      return { code: reply.code, retryAfterSeconds: retry };
    }
    const token = body.access_token;
    if (
      !nonEmpty(token) ||
      !token.startsWith(tokenPrefix) ||
      !boundedSeconds(body.expires_in, minLifetimeSeconds) ||
      body.token_type !== 'DPoP' ||
      !nonEmpty(body.id_token) ||
      'refresh_token' in body
    )
      throw invalidApproval();
    const id = await this.#verify(body.id_token, 'JWT');
    const approval = id[this.#issuer.url + '/claims/action-approval'];
    if (
      id.sub !== record.intent.initiator.ownerId ||
      typeof id.auth_time !== 'number' ||
      !Number.isSafeInteger(id.auth_time) ||
      id.auth_time <= 0 ||
      !object(approval) ||
      approval.request_id !== record.authRequestId ||
      approval.action_digest !== record.digest ||
      approval.decision !== approvedDecision
    )
      throw invalidApproval();
    return {
      consumeToken: token,
      method: verifiedMethod(id, approval.method, this.#requirePasskey),
    };
  }

  /** Advances the approval once, retrying a lost response using its same operation nonce. */
  async consume(record: ApprovalRecord & IssuedState): Promise<ApprovalExecution> {
    const token = record.consumeToken;
    if (!token) throw invalidApproval();
    const endpoint = this.#root + consumePath;
    const metadata = { ...this.#issuer.metadata, token_endpoint: endpoint };
    const reply = await this.#post(record, async () => {
      const body = new URLSearchParams({
        client_id: this.#credential.clientId,
        action_digest: record.digest,
        execution_nonce: record.intent.operationId,
      });
      const headers = new Headers({ accept: 'application/json' });
      await approvalClientAuth(this.#credential.auth, endpoint)(
        metadata,
        oauthClient(this.#credential.clientId, this.#issuer),
        body,
        headers,
      );
      return oauth.protectedResourceRequest(token, 'POST', new URL(endpoint), headers, body, {
        ...requestOptions(this.#issuer),
        DPoP: this.#dpop,
      });
    });
    if (reply.status !== 200) throw issuerFailure(reply.code, reply.status);
    const { execution_id, expires_at } = reply.body;
    const expiresAtMs = typeof expires_at === 'string' ? Date.parse(expires_at) : NaN;
    if (!nonEmpty(execution_id) || !Number.isSafeInteger(expiresAtMs)) throw invalidApproval();
    if (expiresAtMs <= this.approvalNow()) throw issuerFailure('expired_token', 400);
    return { id: execution_id, expiresAtMs };
  }

  async #post(record: ApprovalRecord, send: () => Promise<Response>) {
    if (
      record.proofKeyId !== this.proofKeyId ||
      record.intent.initiator.issuer !== this.#issuer.url ||
      record.intent.initiator.resourceClientId !== this.#credential.clientId
    )
      throw invalidApproval();
    const first = await approvalResponse(send);
    return first.code === 'use_dpop_nonce' && first.nonce ? approvalResponse(send) : first;
  }

  async #verify(token: string, type: string): Promise<Claims> {
    const claims = await new TypedVerifier(this.#issuer, this.#credential.clientId, type).verify(
      token,
    );
    if (
      (Array.isArray(claims.aud) && claims.aud.length !== 1) ||
      typeof claims.exp !== 'number' ||
      this.#issuer.now().getTime() >= claims.exp * 1000
    )
      throw invalidApproval();
    return claims;
  }
}

async function approvalResponse(send: () => Promise<Response>) {
  let response: Response;
  let challengeCode: unknown;
  try {
    response = await send();
  } catch (error) {
    if (!(error instanceof oauth.WWWAuthenticateChallengeError)) throw error;
    response = error.response;
    challengeCode = error.cause.find((challenge) => challenge.scheme === 'dpop')?.parameters.error;
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch (error) {
    if (response.status === 200)
      throw new ApprovalInvalidState('isis approvals: malformed response', { cause: error });
  }
  if (!object(body)) {
    if (response.status === 200) throw invalidApproval();
    body = {};
  }
  const parsed = body as Record<string, unknown>;
  return {
    status: response.status,
    body: parsed,
    code: nonEmpty(parsed.error)
      ? parsed.error
      : nonEmpty(challengeCode)
        ? challengeCode
        : 'invalid_response',
    nonce: response.headers.get('DPoP-Nonce'),
    retryAfter: response.headers.get('Retry-After') ?? '',
  };
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}
function invalidApproval() {
  return new ApprovalInvalidState('isis approvals: invalid approval response or binding');
}

function passkeyOption(value: unknown): boolean {
  if (value === undefined) return false;
  if (typeof value !== 'boolean') throw invalidApproval();
  return value;
}

function verifiedMethod(claims: Claims, method: unknown, requirePasskey: boolean): ApprovalMethod {
  const { amr } = claims;
  if (!Array.isArray(amr)) throw invalidApproval();
  if (
    method === 'passkey' &&
    claims.acr === passkeyACR &&
    amr.length === 2 &&
    amr[0] === 'pop' &&
    amr[1] === 'mfa'
  ) {
    return method;
  }
  if (
    !requirePasskey &&
    (method === 'totp' || method === 'email_code') &&
    claims.acr === '0' &&
    amr.length === 1 &&
    amr[0] === 'otp'
  ) {
    return method;
  }
  throw invalidApproval();
}
