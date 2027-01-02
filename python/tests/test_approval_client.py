"""CIBA wire, issuer verification and bound consumption."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from isis_sdk import (
    ApprovalActionNotEnabled,
    ApprovalBinding,
    ApprovalIntent,
    ApprovalInvalidState,
    ApprovalIssuerError,
    ApprovalOwnerRequired,
    ApprovalRecord,
    ApprovalUnavailable,
    ClientSecret,
    FetchResponse,
    IncomingRequest,
    MemoryReplayStore,
    PrivateKey,
)
from isis_sdk.aio import AsyncIssuer
from isis_sdk.approval_client import _verified_method
from isis_sdk.approval_model import ApprovalIssued
from isis_sdk.approval_protocol import issuer_failure
from isis_sdk.options import parse_discovery_document
from isis_sdk.service_auth import ApprovalProof, ServiceAuthentication
from isis_sdk.testing import FakeIssuer

_ISSUER = "https://issuer.example.test"
_ORIGIN = "https://app.example.test"
_CLIENT = "fixture-resource"
_HANDLE = "a1569d11-2b55-4c45-b369-8e87341ecdfe"
_OPERATION = "95764b62-b1f8-4483-9c2c-cd54d1bf4609"
_EXECUTION = "48dd24bd-6419-415d-a083-39451b21ae1f"
_CONSUME = "isis_approval_fixture"
_NOW = datetime(2030, 1, 1, tzinfo=UTC)


def _metadata(fake: FakeIssuer) -> bytes:
    return json.dumps(
        {
            **fake.discovery_document(),
            "backchannel_authentication_endpoint": _ISSUER + "/oauth2/backchannel-authentication",
            "backchannel_token_delivery_modes_supported": ["poll", 9],
            "token_endpoint": _ISSUER + "/oauth2/token",
        }
    ).encode()


def test_discovery_reads_ciba_delivery_modes() -> None:
    fake = FakeIssuer(url=_ISSUER)
    doc = parse_discovery_document(_metadata(fake), _ISSUER, allow_insecure_requests=False)
    assert doc.backchannel_token_delivery_modes == ("poll",)
    assert doc.backchannel_authentication_endpoint == _ISSUER + "/oauth2/backchannel-authentication"
    altered = {**json.loads(_metadata(fake)), "backchannel_token_delivery_modes_supported": "poll"}
    invalid = parse_discovery_document(
        json.dumps(altered).encode(), _ISSUER, allow_insecure_requests=False
    )
    assert invalid.backchannel_token_delivery_modes == ()


def test_service_authentication_uses_exact_audience_and_public_thumbprint() -> None:
    fake = FakeIssuer(url=_ISSUER)
    key = ec.generate_private_key(ec.SECP256R1())
    auth = ServiceAuthentication(
        fake.metadata(), lambda: _NOW, _CLIENT, PrivateKey(key, "fixture"), dpop_key=key
    )
    url = _ISSUER + "/oauth2/approvals/consume"
    target, body, headers = auth.approval_form(
        url, {"execution_nonce": _OPERATION}, ApprovalProof()
    )
    assert target == url
    form = parse_qs(body.decode())
    assertion = jwt.decode(
        form["client_assertion"][0],
        key.public_key(),
        algorithms=["ES256"],
        audience=url,
        options={"verify_iat": False, "verify_exp": False},
    )
    assert assertion["sub"] == _CLIENT
    public_key = jwt.get_unverified_header(headers["DPoP"])["jwk"]
    encoded = json.dumps(public_key, sort_keys=True, separators=(",", ":")).encode()
    assert auth.proof_key_id == base64.urlsafe_b64encode(
        hashlib.sha256(encoded).digest()
    ).decode().rstrip("=")
    assert (
        ServiceAuthentication(
            fake.metadata(), lambda: _NOW, _CLIENT, ClientSecret("fixture")
        ).proof_key_id
        == ""
    )


@pytest.mark.parametrize(
    "poll_case",
    [
        "valid",
        "require_passkey",
        "totp",
        "email_code",
        "bad_lifetime",
        "long_lifetime",
        "bad_auth_time",
        "bad_digest",
    ],
)
def test_approval_client_wire(poll_case: str) -> None:
    async def run() -> None:
        fake = FakeIssuer(url=_ISSUER, clock=lambda: _NOW)
        metadata = parse_discovery_document(_metadata(fake), _ISSUER, allow_insecure_requests=False)
        issuer = AsyncIssuer(metadata, fake.options(replay_store=MemoryReplayStore()))
        key = ec.generate_private_key(ec.SECP256R1())
        nonce_proofs: list[str] = []
        expires = _NOW + timedelta(seconds=60)
        retry = False
        digest = "frozen-digest"
        past = False
        code_method = poll_case in ("totp", "email_code")
        method = poll_case if code_method else "passkey"
        require_passkey = poll_case == "require_passkey"

        async def post(url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
            nonlocal retry
            form = parse_qs(body.decode())
            assert form["client_id"] == [_CLIENT]
            assert form["client_secret"] == ["fixture"]
            claims = jwt.decode(headers["DPoP"], options={"verify_signature": False})
            assert claims["htm"] == "POST"
            assert claims["htu"] == url
            if url.endswith("/backchannel-authentication"):
                assert form["scope"] == ["openid"]
                assert form["login_hint"] == ["owner"]
                assert form["approval_evidence"] == [evidence]
                assert json.loads(form["authorization_details"][0]) == [
                    {
                        "type": "isis_action_approval",
                        "action_type": "profile.open",
                        "operation_id": _OPERATION,
                        "action_digest": digest,
                        "what": "Open",
                        "why": "Read",
                        **({"minimum_method": "passkey"} if require_passkey else {}),
                    }
                ]
                return _reply(auth_req_id=_HANDLE, interval=5, expires_in=300)
            if url.endswith("/token"):
                assert form["auth_req_id"] == [_HANDLE]
                assert form["grant_type"] == ["urn:openid:params:grant-type:ciba"]
                identity = fake.sign(
                    "JWT",
                    {
                        **fake.standard_claims(_CLIENT, timedelta(seconds=60)),
                        "sub": "owner",
                        "acr": "0" if code_method else "phr",
                        "amr": ["otp"] if code_method else ["pop", "mfa"],
                        "auth_time": 0 if poll_case == "bad_auth_time" else int(_NOW.timestamp()),
                        _ISSUER + "/claims/action-approval": {
                            "action_digest": "another" if poll_case == "bad_digest" else digest,
                            "request_id": _HANDLE,
                            "decision": "approved",
                            "method": method,
                        },
                    },
                )
                lifetime = {"bad_lifetime": 0, "long_lifetime": 301}.get(poll_case, 40)
                return _reply(
                    access_token=_CONSUME,
                    token_type="DPoP",  # noqa: S106
                    expires_in=lifetime,
                    id_token=identity,
                )
            assert url.endswith("/approvals/consume")
            assert form["execution_nonce"] == [_OPERATION]
            assert form["action_digest"] == [digest]
            assert headers["Authorization"] == f"DPoP {_CONSUME}"
            ath = (
                base64.urlsafe_b64encode(hashlib.sha256(_CONSUME.encode()).digest())
                .decode()
                .rstrip("=")
            )
            assert claims["ath"] == ath
            nonce_proofs.append(claims["jti"])
            if not retry:
                retry = True
                assert "nonce" not in claims
                return FetchResponse(
                    401,
                    b"",
                    {
                        "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
                        "DPoP-Nonce": "fixture",
                    },
                )
            assert claims["nonce"] == "fixture"
            deadline = _NOW if past else expires
            return _reply(execution_id=_EXECUTION, expires_at=deadline.isoformat())

        client = issuer.approvals(
            _CLIENT,
            ClientSecret("fixture"),
            dpop_key=key,
            post_form=post,
            require_passkey=require_passkey,
        )
        evidence = fake.sign(
            "isis-approval-evidence+jwt",
            {
                **fake.standard_claims(_CLIENT, timedelta(seconds=60)),
                "sub": "owner",
                "client_id": "assistant",
                "grant_id": "grant",
            },
        )
        gate = issuer.gate(_ORIGIN)
        claims = {
            **fake.standard_claims(_ORIGIN, timedelta(seconds=60)),
            "sub": "owner",
            "subject_type": "user",
            "credential": "oauth",
            "htm": "POST",
            "htu": _ORIGIN + "/mcp",
        }
        missing = fake.sign("isis-assertion+jwt", claims)
        missing_caller = await gate.verify(
            IncomingRequest("POST", "/mcp", {"X-Isis-Assertion": missing})
        )
        with pytest.raises(ApprovalOwnerRequired, match="owner required"):
            await client.grant(missing_caller)
        assertion = fake.sign(
            "isis-assertion+jwt",
            {
                **claims,
                "jti": "separate-assertion",
                "approval_evidence": evidence,
            },
        )
        caller = await gate.verify(IncomingRequest("POST", "/mcp", {"X-Isis-Assertion": assertion}))
        grant = await client.grant(caller)
        with pytest.raises(ApprovalUnavailable, match="unavailable"):
            await client.grant(replace(caller))
        record = ApprovalRecord(
            request_id="fixture",
            operation_key="operation",
            action_type="profile.open",
            action_version="1",
            digest=digest,
            intent=ApprovalIntent(grant.binding, _OPERATION, b"shopping", "Open", "Read"),
            proof_key_id=client.proof_key_id,
        )
        ack = await client.request(record, grant.evidence)
        assert ack.auth_request_id == _HANDLE
        record = replace(record, stage="polling", auth_request_id=ack.auth_request_id)
        if poll_case not in ("valid", "require_passkey") and not code_method:
            with pytest.raises(ApprovalInvalidState, match="invalid approval"):
                await client.poll(record)
            return
        result = await client.poll(record)
        assert isinstance(result, ApprovalIssued)
        assert result.method == method
        record = replace(record, stage="issued", consume_token=_CONSUME)
        execution = await client.consume(record)
        assert execution.id == _EXECUTION
        assert execution.expires_at_ms == int(expires.timestamp() * 1000)
        assert len(set(nonce_proofs)) == 2
        past = True
        with pytest.raises(ApprovalIssuerError, match="expired_token"):
            await client.consume(record)

    asyncio.run(run())


def _reply(**body: object) -> FetchResponse:
    return FetchResponse(200, json.dumps(body).encode())


_METHOD_VECTORS = json.loads(
    (Path(__file__).parents[2] / "spec/vectors/v1/approval_decision_methods.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", _METHOD_VECTORS, ids=lambda vector: vector["name"])
@pytest.mark.parametrize("require_passkey", [False, True])
def test_accepts_only_decision_methods_allowed_by_the_policy(
    vector: dict[str, Any], require_passkey: bool
) -> None:
    claims = {"acr": vector["acr"], "amr": vector["amr"]}
    if vector["require_passkey" if require_passkey else "default"]:
        assert (
            _verified_method(claims, vector["method"], require_passkey=require_passkey)
            == vector["method"]
        )
    else:
        with pytest.raises(ApprovalInvalidState):
            _verified_method(claims, vector["method"], require_passkey=require_passkey)


_REQUEST_ERRORS = json.loads(
    (Path(__file__).parents[2] / "spec/vectors/v1/approval_request_errors.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", _REQUEST_ERRORS, ids=lambda vector: vector["name"])
def test_approval_request_errors(vector: dict[str, Any]) -> None:
    expected = (
        ApprovalOwnerRequired if vector["code"] == "owner_required" else ApprovalActionNotEnabled
    )
    if vector["path"] == "backchannel" and not vector["evidence_present"]:
        assert isinstance(issuer_failure(vector["code"], vector["http_status"]), expected)
        return

    async def run() -> None:
        sent = False
        fake = FakeIssuer(url=_ISSUER, clock=lambda: _NOW)
        metadata = parse_discovery_document(_metadata(fake), _ISSUER, allow_insecure_requests=False)
        issuer = AsyncIssuer(metadata, fake.options(replay_store=MemoryReplayStore()))

        async def post(url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
            nonlocal sent
            sent = True
            return FetchResponse(
                vector["http_status"], json.dumps({"error": vector["code"]}).encode()
            )

        client = issuer.approvals(
            _CLIENT,
            ClientSecret("fixture"),
            dpop_key=ec.generate_private_key(ec.SECP256R1()),
            post_form=post,
        )
        if vector["path"] == "gate":
            signed = fake.sign(
                "isis-assertion+jwt",
                {
                    **fake.standard_claims(_ORIGIN, timedelta(seconds=60)),
                    "sub": "owner",
                    "subject_type": "user",
                    "credential": "oauth",
                    "htm": "POST",
                    "htu": _ORIGIN + "/mcp",
                    **vector["gate_claims"],
                },
            )
            caller = await issuer.gate(_ORIGIN).verify(
                IncomingRequest("POST", "/mcp", {"X-Isis-Assertion": signed})
            )
            with pytest.raises(expected):
                await client.grant(caller)
            assert sent is vector["request_sent"]
            return
        draft = ApprovalRecord(
            request_id="fixture",
            operation_key="operation",
            action_type=vector["action_type"],
            action_version="1",
            digest="frozen-digest",
            intent=ApprovalIntent(
                ApprovalBinding(_ISSUER, _CLIENT, "owner", "assistant", "grant"),
                _OPERATION,
                b"shopping",
                "Open",
                "Read",
            ),
            proof_key_id=client.proof_key_id,
        )
        evidence = fake.sign(
            "isis-approval-evidence+jwt",
            {
                **fake.standard_claims(_CLIENT, timedelta(seconds=60)),
                "sub": "owner",
                "client_id": "assistant",
                "grant_id": "grant",
            },
        )
        with pytest.raises(expected):
            await client.request(draft, evidence)
        assert sent

    asyncio.run(run())
