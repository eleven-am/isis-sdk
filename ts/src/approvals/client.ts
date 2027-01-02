/** Isis CIBA over the existing OAuth request and DPoP transport. */
import * as oauth from 'oauth4webapi';
import type { Caller, Claims } from '../caller.js';
import { approvalClientAuth } from '../clientauth.js';
import type { ClientAuth } from '../clientauth.js';
import { isVerifiedApprovalCaller } from '../gate.js';
import type { Issuer } from '../issuer.js';
import { TypedVerifier } from '../jwt.js';
import { oauthClient, requestOptions } from '../oauth.js';
import { approvalBindingParts } from './model.js';
import type {
  ApprovalBinding,
  ApprovalExecution,
  ApprovalRecord,
  ApprovalTransport,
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

/** One confidential CIBA transport bound to the same persistent DPoP key for all requests. */
export class ApprovalClient implements ApprovalTransport {
  readonly proofKeyId: string;
  readonly #issuer: Issuer;
  readonly #credential: Credential;
  readonly #dpop: oauth.DPoPHandle;
  readonly #root: string;

  private constructor(
    issuer: Issuer,
    credential: Credential,
    dpop: oauth.DPoPHandle,
    proofKeyId: string,
  ) {
    this.#issuer = issuer;
    this.#credential = credential;
    this.#dpop = dpop;
    this.proofKeyId = proofKeyId;
    this.#root = issuer.url.replace(/\/$/u, '');
  }

  /** Requires Isis Core Poll discovery and only the issuer's fixed approval endpoints. */
  static async create(
    issuer: Issuer,
    credential: Credential,
    dpop: oauth.DPoPHandle,
  ): Promise<ApprovalClient> {
    const root = issuer.url.replace(/\/$/u, '');
    if (
      issuer.profile.name !== 'isis' ||
      issuer.metadata.backchannel_authentication_endpoint !== root + startPath ||
      issuer.metadata.token_endpoint !== root + '/oauth2/token' ||
      !issuer.metadata.backchannel_token_delivery_modes_supported?.includes('poll')
    ) {
      throw invalidApproval();
    }
    return new ApprovalClient(issuer, credential, dpop, await dpop.calculateThumbprint());
  }

  /** Extracts approval evidence only from a successfully verified Isis gate request. */
  async grant(caller: Caller): Promise<ApprovalGrant> {
    const raw = caller.claims.approval_evidence;
    if (
      !isVerifiedApprovalCaller(caller) ||
      caller.claims.iss !== this.#issuer.url ||
      typeof raw !== 'string'
    ) {
      throw invalidApproval();
    }
    const binding = await this.#verifyEvidence(raw);
    if (binding.ownerId !== caller.claims.sub) throw invalidApproval();
    return { binding, evidence: raw };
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
    const expected = approvalBindingParts(record.intent.initiator);
    if (!approvalBindingParts(binding).every((part, index) => part === expected[index]))
      throw invalidApproval();
    const details = {
      type: 'isis_action_approval',
      action_type: record.actionType,
      operation_id: record.intent.operationId,
      action_digest: record.digest,
      what: record.intent.what,
      why: record.intent.why,
      preview: record.intent.preview,
    };
    const endpoint = this.#root + startPath;
    // The form request's DPoP-capable HTTP wrapper sends the supplied parameters without a grant type.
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
    const { auth_req_id, expires_in, interval } = reply.body;
    if (
      reply.status !== 200 ||
      !nonEmpty(auth_req_id) ||
      typeof expires_in !== 'number' ||
      typeof interval !== 'number'
    ) {
      throw invalidApproval();
    }
    return { authRequestId: auth_req_id, expiresIn: expires_in, interval };
  }

  /** Checks CIBA and validates the signed identity and action before exposing a consume token. */
  async poll(record: ApprovalRecord) {
    if (!record.authRequestId) throw invalidApproval();
    const endpoint = this.#root + '/oauth2/token';
    const reply = await this.#post(record, () =>
      oauth.backchannelAuthenticationGrantRequest(
        this.#issuer.metadata,
        oauthClient(this.#credential.clientId, this.#issuer),
        approvalClientAuth(this.#credential.auth, endpoint),
        record.authRequestId ?? '',
        { ...requestOptions(this.#issuer), DPoP: this.#dpop },
      ),
    );
    const body = reply.body;
    if (reply.status !== 200)
      return { code: nonEmpty(body.error) ? body.error : 'invalid_response' };
    const token = body.access_token;
    if (
      !nonEmpty(token) ||
      !token.startsWith('isis_approval_') ||
      body.token_type !== 'DPoP' ||
      !nonEmpty(body.id_token) ||
      'refresh_token' in body
    )
      throw invalidApproval();
    const id = await this.#verify(body.id_token, 'JWT');
    const approval = id[this.#issuer.url + '/claims/action-approval'];
    if (
      id.sub !== record.intent.initiator.ownerId ||
      id.acr !== 'phr' ||
      typeof id.auth_time !== 'number' ||
      !object(approval) ||
      approval.request_id !== record.authRequestId ||
      approval.action_digest !== record.digest ||
      approval.decision !== 'approved'
    )
      throw invalidApproval();
    return { consumeToken: token };
  }

  /** Advances the approval once, retrying a lost response using its same operation nonce. */
  async consume(record: ApprovalRecord): Promise<ApprovalExecution> {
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
    const { execution_id, expires_at } = reply.body;
    const expiresAtMs = typeof expires_at === 'string' ? Date.parse(expires_at) : NaN;
    if (reply.status !== 200 || !nonEmpty(execution_id) || !Number.isSafeInteger(expiresAtMs))
      throw invalidApproval();
    return { id: execution_id, expiresAtMs };
  }

  async #post(record: ApprovalRecord, send: () => Promise<Response>) {
    if (
      record.proofKeyId !== this.proofKeyId ||
      record.intent.initiator.issuer !== this.#issuer.url ||
      record.intent.initiator.resourceClientId !== this.#credential.clientId
    )
      throw invalidApproval();
    const first = await readResponse(await send());
    return first.body.error === 'use_dpop_nonce' ? readResponse(await send()) : first;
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

async function readResponse(response: Response) {
  const body: unknown = await response.json();
  if (!object(body)) throw invalidApproval();
  return { status: response.status, body };
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}
function invalidApproval() {
  return new Error('isis approvals: invalid approval response or binding');
}
