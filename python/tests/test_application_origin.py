"""Shared response vectors for the service's exact-origin lookup."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from isis_sdk.application_origin import origin_url, registered_origin
from isis_sdk.errors import IsisError
from isis_sdk.fetch import FetchResponse

_VECTORS = json.loads(
    (Path(__file__).parents[2] / "spec/vectors/v1/application_origin_lookup.json").read_text()
)


@pytest.mark.parametrize("entry", _VECTORS["responses"], ids=lambda entry: entry["name"])
def test_origin_response(entry: dict[str, object]) -> None:
    response = FetchResponse(
        int(str(entry["status"])),
        str(entry["body"]).encode(),
        {"Content-Type": "application/json"},
    )
    if "registered" not in entry:
        with pytest.raises(IsisError):
            registered_origin(response)
    else:
        assert registered_origin(response) == entry["registered"]


def test_origin_query_is_encoded() -> None:
    assert (
        origin_url("https://isis.example.test", _VECTORS["origin"])
        == "https://isis.example.test/api/application-origin?origin=https%3A%2F%2Fapp.example.test%3A8443"
    )


def test_service_lookup_reuses_a_normal_bearer_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime
    from urllib.parse import parse_qs

    from isis_sdk.fetch import UrllibFetcher
    from isis_sdk.options import IssuerMetadata
    from isis_sdk.service_auth import ClientSecret, ServiceAuthentication
    from isis_sdk.streams import ServiceClient

    issuer = "https://isis.example.test"

    def clock() -> datetime:
        return datetime(2026, 12, 31, tzinfo=UTC)

    tokens: list[str] = []

    def post(url: str, body: bytes, headers: object) -> FetchResponse:
        assert url == issuer + "/oauth2/token"
        form = parse_qs(body.decode())
        assert form["resource"] == [issuer + "/mcp"]
        assert form["scope"] == ["isis.application_origins:read"]
        tokens.append(url)
        return FetchResponse(
            200, b'{"access_token":"sample","token_type":"bearer","expires_in":300}'
        )

    def get(_: object, url: str, headers: dict[str, str]) -> FetchResponse:
        assert url == origin_url(issuer, _VECTORS["origin"])
        assert headers == {"Authorization": "Bearer sample"}
        return FetchResponse(200, b'{"registered":true}', {"Content-Type": "application/json"})

    monkeypatch.setattr(UrllibFetcher, "get", get)
    metadata = IssuerMetadata(
        issuer=issuer, jwks_uri=issuer + "/jwks", token_endpoint=issuer + "/oauth2/token"
    )
    auth = ServiceAuthentication(metadata, clock, "svc-test", ClientSecret("example"))
    service = ServiceClient(auth, clock, post)
    assert service.is_registered_application_origin(_VECTORS["origin"])
    assert service.is_registered_application_origin(_VECTORS["origin"])
    assert len(tokens) == 1
