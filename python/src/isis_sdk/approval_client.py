"""Async CIBA transport for the registered resource API client."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from isis_sdk._effects import AsyncVerification, run_async
from isis_sdk._gatecore import is_verified_approval_caller
from isis_sdk._verify import VerifiedToken, verify_token
from isis_sdk.approval_model import (
    ApprovalAcknowledgment,
    ApprovalBinding,
    ApprovalExecution,
    ApprovalIssued,
    ApprovalMethod,
    ApprovalPollStatus,
    ApprovalRecord,
)
from isis_sdk.approval_protocol import (
    APPROVED_DECISION,
    LIFETIME_SECONDS,
    MIN_LIFETIME_SECONDS,
    PASSKEY_ACR,
    TOKEN_PATH,
    TOKEN_PREFIX,
    ApprovalActionNotEnabled,
    ApprovalInvalidState,
    ApprovalOwnerRequired,
    ApprovalUnavailable,
    issuer_failure,
    oauth_code,
    retry_after_seconds,
)
from isis_sdk.caller import Caller
from isis_sdk.errors import IsisError
from isis_sdk.fetch import FetchResponse
from isis_sdk.options import IssuerMetadata
from isis_sdk.service_auth import ApprovalProof, AsyncPostForm, ServiceAuthentication, token_body

_START = "/oauth2/backchannel-authentication"
_CONSUME = "/oauth2/approvals/consume"
_CIBA = "urn:openid:params:grant-type:ciba"


@dataclass(frozen=True)
class ApprovalGrant:
    """Original-call binding and short-lived evidence from a verified request."""

    binding: ApprovalBinding
    evidence: str = field(repr=False)


class ApprovalClient:
    """Configure CIBA on an existing confidential resource client and persistent DPoP key."""

    def __init__(
        self,
        metadata: IssuerMetadata,
        verification: AsyncVerification,
        auth: ServiceAuthentication,
        post: AsyncPostForm,
        *,
        require_passkey: bool = False,
    ) -> None:
        self._root = metadata.issuer.rstrip("/")
        if (
            not isinstance(require_passkey, bool)
            or not auth.proof_key_id
            or metadata.backchannel_authentication_endpoint != self._root + _START
            or metadata.token_endpoint != self._root + TOKEN_PATH
            or "poll" not in metadata.backchannel_token_delivery_modes
        ):
            raise _invalid()
        self._require_passkey = require_passkey
        self._verification = verification
        self._auth = auth
        self._post = post
        self._nonce = ""
        self._proof_key_id = auth.proof_key_id

    @property
    def proof_key_id(self) -> str:
        """Public thumbprint of the proof key bound across the operation."""
        return self._proof_key_id

    def approval_now(self) -> int:
        """Read the same epoch-millisecond clock used to validate approval artifacts."""
        return int(self._verification.context.clock().timestamp() * 1_000)

    async def grant(self, caller: Caller) -> ApprovalGrant:
        """Verify and extract original-call evidence from an admitted gate request."""
        evidence = caller.claims.get("approval_evidence")
        if not is_verified_approval_caller(caller) or caller.claims.get("iss") != self._auth.issuer:
            raise ApprovalUnavailable("isis approvals: request unavailable")
        if not isinstance(evidence, str) or not evidence:
            if caller.claims.get("approval_action_not_enabled") is True:
                raise ApprovalActionNotEnabled("isis approvals: action not enabled")
            raise ApprovalOwnerRequired("isis approvals: owner required")
        try:
            binding = await self._binding(evidence)
        except (IsisError, ApprovalInvalidState) as error:
            raise ApprovalUnavailable("isis approvals: request unavailable") from error
        if binding.owner_id != caller.claims.get("sub"):
            raise ApprovalUnavailable("isis approvals: request unavailable")
        return ApprovalGrant(binding, evidence)

    async def _binding(self, raw: str) -> ApprovalBinding:
        token = await self._verify(raw, "isis-approval-evidence+jwt")
        return ApprovalBinding(
            self._auth.issuer,
            self._auth.client_id,
            _text(token.payload.get("sub")),
            _text(token.payload.get("client_id")),
            _text(token.payload.get("grant_id")),
        )

    async def request(self, draft: ApprovalRecord, evidence: str) -> ApprovalAcknowledgment:
        """Submit one frozen action with evidence bound to its original grant."""
        if await self._binding(evidence) != draft.intent.initiator:
            raise _invalid()
        details = {
            "type": "isis_action_approval",
            "action_type": draft.action_type,
            "operation_id": draft.intent.operation_id,
            "action_digest": draft.digest,
            "what": draft.intent.what,
            "why": draft.intent.why,
        }
        if draft.intent.preview is not None:
            details["preview"] = draft.intent.preview
        if self._require_passkey:
            details["minimum_method"] = "passkey"
        self._check_client(draft)
        reply = await self._send(
            _START,
            {
                "scope": "openid",
                "login_hint": draft.intent.initiator.owner_id,
                "approval_evidence": evidence,
                "authorization_details": json.dumps([details]),
            },
        )
        body = reply.body
        if reply.status != 200:
            raise issuer_failure(reply.code, reply.status)
        return ApprovalAcknowledgment(
            _text(body.get("auth_req_id")),
            _integer(body.get("expires_in")),
            _integer(body.get("interval")),
        )

    async def poll(self, request: ApprovalRecord) -> ApprovalPollStatus | ApprovalIssued:
        """Check status and verify the identity token before returning a consume token."""
        self._check_client(request)
        reply = await self._send(
            TOKEN_PATH,
            {
                "grant_type": _CIBA,
                "auth_req_id": _text(request.auth_request_id),
            },
        )
        body = reply.body
        if reply.status != 200:
            retry = (
                retry_after_seconds(reply.retry_after, self._verification.context.clock())
                if reply.status == 503 and reply.code == "temporarily_unavailable"
                else 0
            )
            return ApprovalPollStatus(reply.code, retry)
        token = _text(body.get("access_token"))
        if (
            body.get("token_type") != "DPoP"
            or "refresh_token" in body
            or not token.startswith(TOKEN_PREFIX)
            or not MIN_LIFETIME_SECONDS <= _integer(body.get("expires_in")) <= LIFETIME_SECONDS
        ):
            raise _invalid()
        identity = await self._verify(_text(body.get("id_token")), "JWT")
        approval = identity.payload.get(self._auth.issuer + "/claims/action-approval")
        if (
            identity.payload.get("sub") != request.intent.initiator.owner_id
            or _integer(identity.payload.get("auth_time")) <= 0
            or not isinstance(approval, dict)
            or approval.get("request_id") != request.auth_request_id
            or approval.get("action_digest") != request.digest
            or approval.get("decision") != APPROVED_DECISION
        ):
            raise _invalid()
        method = _verified_method(
            identity.payload, approval.get("method"), require_passkey=self._require_passkey
        )
        return ApprovalIssued(token, method)

    async def consume(self, request: ApprovalRecord) -> ApprovalExecution:
        """Use the original operation ID as the durable consume nonce."""
        self._check_client(request)
        reply = await self._send(
            _CONSUME,
            {
                "action_digest": request.digest,
                "execution_nonce": request.intent.operation_id,
            },
            _text(request.consume_token),
        )
        body = reply.body
        if reply.status != 200:
            raise issuer_failure(reply.code, reply.status)
        try:
            expiry = datetime.fromisoformat(_text(body.get("expires_at")))
        except ValueError:
            raise _invalid() from None
        if expiry.tzinfo is None:
            raise _invalid()
        deadline = int(expiry.timestamp() * 1_000)
        if deadline <= self.approval_now():
            raise issuer_failure("expired_token", 400)
        return ApprovalExecution(_text(body.get("execution_id")), deadline)

    def _check_client(self, record: ApprovalRecord) -> None:
        if (
            record.proof_key_id != self.proof_key_id
            or record.intent.initiator.issuer != self._auth.issuer
            or record.intent.initiator.resource_client_id != self._auth.client_id
        ):
            raise _invalid()

    async def _verify(self, raw: str, token_type: str) -> VerifiedToken:
        ctx = self._verification.context
        verified = await run_async(
            verify_token(ctx, raw, self._auth.client_id, token_type), self._verification
        )
        audiences = verified.payload.get("aud")
        if (
            isinstance(audiences, list) and len(audiences) != 1
        ) or ctx.clock().timestamp() >= verified.claims.expires_at:
            raise _invalid()
        return verified

    async def _send(self, path: str, form: dict[str, str], token: str = "") -> _ApprovalReply:
        endpoint = self._root + path
        result = await self._post(
            *self._auth.approval_form(endpoint, form, ApprovalProof(self._nonce, token))
        )
        reply = self._read(result)
        if reply.code == "use_dpop_nonce" and _header(result, "dpop-nonce"):
            result = await self._post(
                *self._auth.approval_form(endpoint, form, ApprovalProof(self._nonce, token))
            )
            reply = self._read(result)
        return reply

    def _read(self, response: FetchResponse) -> _ApprovalReply:
        if nonce := _header(response, "dpop-nonce"):
            self._nonce = nonce
        try:
            body = token_body(response)
        except IsisError as error:
            if response.status == 200:
                raise _invalid() from error
            body = {}
        code = oauth_code(body.get("error"), _header(response, "www-authenticate"))
        return _ApprovalReply(response.status, body, code, _header(response, "retry-after"))


@dataclass(frozen=True)
class _ApprovalReply:
    status: int
    body: dict[str, object] = field(repr=False)
    code: str
    retry_after: str


def _header(response: FetchResponse, field: str) -> str:
    return next((value for name, value in response.headers.items() if name.lower() == field), "")


def _invalid() -> ApprovalInvalidState:
    return ApprovalInvalidState("isis approvals: invalid approval response or binding")


def _text(value: object) -> str:
    if isinstance(value, str) and value:
        return value
    raise _invalid()


def _integer(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise _invalid()


def _verified_method(
    claims: Mapping[str, object], method: object, *, require_passkey: bool
) -> ApprovalMethod:
    if (
        method == "passkey"
        and claims.get("acr") == PASSKEY_ACR
        and claims.get("amr") == ["pop", "mfa"]
    ):
        return "passkey"
    if not require_passkey and claims.get("acr") == "0" and claims.get("amr") == ["otp"]:
        if method == "totp":
            return "totp"
        if method == "email_code":
            return "email_code"
    raise _invalid()
