"""Streams ticket requests and the shared identifier grammar."""

from __future__ import annotations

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
