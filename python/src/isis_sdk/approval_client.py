"""Async CIBA transport for the registered resource API client."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime

from isis_sdk._effects import AsyncVerification, run_async
from isis_sdk._verify import VerifiedToken, verify_token
from isis_sdk.approval_model import (
    ApprovalAcknowledgment,
    ApprovalBinding,
    ApprovalExecution,
    ApprovalIssued,
    ApprovalPollStatus,
    ApprovalRecord,
)
from isis_sdk.caller import Caller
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
    ) -> None:
        self._root = metadata.issuer.rstrip("/")
        if (
            not auth.proof_key_id
            or metadata.backchannel_authentication_endpoint != self._root + _START
            or metadata.token_endpoint != self._root + "/oauth2/token"
            or "poll" not in metadata.backchannel_token_delivery_modes
        ):
            raise _invalid()
        self._verification = verification
        self._auth = auth
        self._post = post
        self._nonce = ""
        self._proof_key_id = auth.proof_key_id

    @property
    def proof_key_id(self) -> str:
        """Public thumbprint of the proof key bound across the operation."""
        return self._proof_key_id

    async def grant(self, caller: Caller) -> ApprovalGrant:
        """Verify and extract original-call evidence from an admitted gate request."""
        evidence = caller.claims.get("approval_evidence")
        if not caller._isis_gate_verified or caller.claims.get("iss") != self._auth.issuer:
            raise _invalid()
        if not isinstance(evidence, str) or not evidence:
            raise _invalid()
        binding = await self._binding(evidence)
        if binding.owner_id != caller.claims.get("sub"):
            raise _invalid()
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
        self._check_client(draft)
        status, body = await self._send(
            _START,
            {
                "scope": "openid",
                "login_hint": draft.intent.initiator.owner_id,
                "approval_evidence": evidence,
                "authorization_details": json.dumps([details]),
            },
        )
        if status != 200:
            raise _invalid()
        return ApprovalAcknowledgment(
            _text(body.get("auth_req_id")),
            _integer(body.get("expires_in")),
            _integer(body.get("interval")),
        )

    async def poll(self, request: ApprovalRecord) -> ApprovalPollStatus | ApprovalIssued:
        """Check status and verify the identity token before returning a consume token."""
        self._check_client(request)
        status, body = await self._send(
            "/oauth2/token",
            {
                "grant_type": _CIBA,
                "auth_req_id": _text(request.auth_request_id),
            },
        )
        if status != 200:
            error = body.get("error")
            return ApprovalPollStatus(
                error if isinstance(error, str) and error else "invalid_response"
            )
        token = _text(body.get("access_token"))
        if (
            body.get("token_type") != "DPoP"
            or "refresh_token" in body
            or not token.startswith("isis_approval_")
        ):
            raise _invalid()
        identity = await self._verify(_text(body.get("id_token")), "JWT")
        approval = identity.payload.get(self._auth.issuer + "/claims/action-approval")
        if (
            identity.payload.get("sub") != request.intent.initiator.owner_id
            or identity.payload.get("acr") != "phr"
            or _integer(identity.payload.get("auth_time")) <= 0
            or not isinstance(approval, dict)
            or approval.get("request_id") != request.auth_request_id
            or approval.get("action_digest") != request.digest
            or approval.get("decision") != "approved"
        ):
            raise _invalid()
        return ApprovalIssued(token)

    async def consume(self, request: ApprovalRecord) -> ApprovalExecution:
        """Use the original operation ID as the durable consume nonce."""
        self._check_client(request)
        status, body = await self._send(
            _CONSUME,
            {
                "action_digest": request.digest,
                "execution_nonce": request.intent.operation_id,
            },
            _text(request.consume_token),
        )
        if status != 200:
            raise _invalid()
        try:
            expiry = datetime.fromisoformat(_text(body.get("expires_at")))
        except ValueError:
            raise _invalid() from None
        if expiry.tzinfo is None:
            raise _invalid()
        return ApprovalExecution(_text(body.get("execution_id")), int(expiry.timestamp() * 1_000))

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

    async def _send(
        self, path: str, form: dict[str, str], token: str = ""
    ) -> tuple[int, dict[str, object]]:
        try:
            result = await self._post(
                *self._auth.approval_form(
                    self._root + path, form, ApprovalProof(self._nonce, token)
                )
            )
            body = self._read(result)
            if body.get("error") == "use_dpop_nonce" and _nonce_of(result):
                result = await self._post(
                    *self._auth.approval_form(
                        self._root + path, form, ApprovalProof(self._nonce, token)
                    )
                )
                body = self._read(result)
        except OSError:
            raise _invalid() from None
        return result.status, body

    def _read(self, response: FetchResponse) -> dict[str, object]:
        if nonce := _nonce_of(response):
            self._nonce = nonce
        return token_body(response)


def _nonce_of(response: FetchResponse) -> str:
    return next(
        (value for name, value in response.headers.items() if name.lower() == "dpop-nonce"), ""
    )


def _invalid() -> ValueError:
    return ValueError("isis approvals: invalid approval response or binding")


def _text(value: object) -> str:
    if isinstance(value, str) and value:
        return value
    raise _invalid()


def _integer(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise _invalid()
