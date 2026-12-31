"""Streams ticket requests and the shared identifier grammar."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from isis_sdk import (
    ClientSecret,
    FetchResponse,
    IsisError,
    Issuer,
    IssuerMetadata,
    IssuerOptions,
    PrivateKey,
    valid_stream_id,
    valid_stream_namespace,
)
from isis_sdk.aio import AsyncIssuer

RESOURCE = "https://streams.maix.ovh"
ISSUER = "https://isis.example.test"
RECIPIENT = "c3b4ced8-ecdc-4dec-8929-b04a951214dc"
RESPONSE_TYPE = "https://isis.maix.ovh/token-types/isis-stream-read"
NOW = datetime(2030, 1, 1, tzinfo=UTC)


def test_identifier_grammar() -> None:
    path = Path(__file__).resolve().parents[2] / "spec/vectors/v1/streams_ids.json"
    cases = json.loads(path.read_text())
    for name, check in (("namespace", valid_stream_namespace), ("stream_id", valid_stream_id)):
        for value in cases[name]["valid"]:
            assert check(value), value
        for value in cases[name]["invalid"]:
            assert not check(value), value


@pytest.mark.parametrize("token_type", [RESPONSE_TYPE, "Bearer"])
def test_ticket_request_and_response_type(token_type: str) -> None:
    def post(url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        assert url == ISSUER + "/token"
        assert headers["Authorization"].startswith("Basic ")
        form = parse_qs(body.decode())
        assert form["grant_type"] == ["client_credentials"]
        assert form["resource"] == [RESOURCE]
        assert "scope" not in form
        assert json.loads(form["authorization_details"][0]) == [
            {"type": "isis_stream_read", "stream_id": "readable/feed", "recipient": RECIPIENT}
        ]
        return _answer(token_type)

    service = _issuer().service("svc_example", ClientSecret("fixture"), post_form=post)
    if token_type == RESPONSE_TYPE:
        ticket = service.stream_ticket(RESOURCE, "readable/feed", RECIPIENT)
        assert ticket.value == "ticket"
        assert ticket.expires_at == NOW + timedelta(minutes=15)
    else:
        with pytest.raises(IsisError, match="invalid_response"):
            service.stream_ticket(RESOURCE, "readable/feed", RECIPIENT)


def test_private_key_authentication_signs_a_fresh_assertion_on_the_dpop_nonce_retry() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    assertions: list[str] = []

    def post(url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        assert url == ISSUER + "/token"
        assert "Authorization" not in headers
        form = parse_qs(body.decode())
        assertion = jwt.decode(
            form["client_assertion"][0],
            key.public_key(),
            algorithms=["ES256"],
            audience=ISSUER,
            options={"verify_iat": False, "verify_exp": False},
        )
        assertions.append(assertion["jti"])
        proof = jwt.decode(headers["DPoP"], options={"verify_signature": False})
        assert proof["htu"] == ISSUER + "/token"
        if len(assertions) == 1:
            assert "nonce" not in proof
            return FetchResponse(400, b'{"error":"use_dpop_nonce"}', {"DPoP-Nonce": "fixture"})
        assert proof["nonce"] == "fixture"
        return _answer(RESPONSE_TYPE)

    service = _issuer().service("svc_example", PrivateKey(key, "key"), post_form=post, dpop_key=key)
    assert service.stream_ticket(RESOURCE, "readable/feed", RECIPIENT).value == "ticket"
    assert len(set(assertions)) == 2


@pytest.mark.parametrize(
    "override",
    [
        {"expires_in": 0},
        {"expires_in": 3601},
        {"refresh_token": ""},
        {"refresh_token": None},
    ],
)
def test_ticket_rejects_an_invalid_response(override: dict[str, object]) -> None:
    def post(url: str, body: bytes, headers: Mapping[str, str]) -> FetchResponse:
        reply = {"access_token": "ticket", "token_type": RESPONSE_TYPE, "expires_in": 900}
        return FetchResponse(200, json.dumps({**reply, **override}).encode())

    service = _issuer().service("svc_example", ClientSecret("fixture"), post_form=post)
    with pytest.raises(IsisError, match="invalid_response"):
        service.stream_ticket(RESOURCE, "readable/feed", RECIPIENT)


def _answer(token_type: str) -> FetchResponse:
    return FetchResponse(
        200,
        json.dumps(
            {"access_token": "ticket", "token_type": token_type, "expires_in": 900}
        ).encode(),
    )


def _issuer() -> Issuer:
    return Issuer(
        IssuerMetadata(issuer=ISSUER, jwks_uri=ISSUER + "/jwks", token_endpoint=ISSUER + "/token"),
        IssuerOptions(clock=lambda: NOW),
    )


def test_cancelling_async_ticket_request_closes_the_socket() -> None:
    async def scenario() -> None:
        received = asyncio.Event()
        disconnected = asyncio.Event()

        async def token_endpoint(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                headers = dict(
                    (name.lower(), value.strip())
                    for line in head.split(b"\r\n")[1:]
                    if b":" in line
                    for name, value in [line.split(b":", 1)]
                )
                await reader.readexactly(int(headers[b"content-length"]))
                received.set()
                if await reader.read(1) == b"":
                    disconnected.set()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(token_endpoint, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            metadata = IssuerMetadata(
                issuer=ISSUER,
                jwks_uri=ISSUER + "/jwks",
                token_endpoint=f"http://127.0.0.1:{port}/token",
            )
            issuer = AsyncIssuer(
                metadata, IssuerOptions(clock=lambda: NOW, allow_insecure_requests=True)
            )
            service = issuer.service("svc_example", ClientSecret("fixture"))
            call = asyncio.create_task(service.stream_ticket(RESOURCE, "readable/feed", RECIPIENT))
            await asyncio.wait_for(received.wait(), timeout=3)
            call.cancel()
            with pytest.raises(asyncio.CancelledError):
                await call
            await asyncio.wait_for(disconnected.wait(), timeout=3)

    asyncio.run(scenario())
