"""Issuer construction, options and discovery."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import pytest

from _flavors import Flavor
from _tokens import (
    DISCOVERY_URI,
    ISSUER,
    JWKS_URI,
    START,
    AcceptAllReplays,
    KeyServer,
    Timeline,
    build_issuer,
    mint,
    signer,
    standard_claims,
    verify_raw,
)
from isis_sdk import (
    ConfigurationError,
    DiscoveryError,
    FetchResponse,
    Issuer,
    IssuerMetadata,
    IssuerMismatchError,
    IssuerOptions,
)
from isis_sdk.options import parse_discovery_document

KEY_1 = signer("key-1")
KEY_2 = signer("key-2")
START_SECONDS = int(START.timestamp())
HOUR_CLAIMS = standard_claims(exp=START_SECONDS + 3600)


def valid_token() -> str:
    return mint(KEY_1, HOUR_CLAIMS)


@pytest.mark.parametrize(
    "overrides",
    [
        {"key_max_age": timedelta(seconds=10), "key_refetch_interval": timedelta(seconds=30)},
        {"key_expiry": timedelta(minutes=1)},
    ],
)
def test_inconsistent_key_cache_timings_are_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline, overrides: dict[str, timedelta]
) -> None:
    with pytest.raises(ConfigurationError):
        build_issuer(flavor, key_server, timeline, **overrides)


@pytest.mark.parametrize("fetcher", [None, "https://isis.test"])
def test_a_fetcher_that_is_not_callable_is_refused_at_construction(
    flavor: Flavor, fetcher: Any
) -> None:
    with pytest.raises(ConfigurationError, match="fetcher"):
        flavor.discover(ISSUER, IssuerOptions(fetcher=fetcher))


def test_discovery_creates_an_issuer_from_the_document(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    options = IssuerOptions(
        fetcher=key_server, clock=timeline.clock, replay_store=AcceptAllReplays()
    )
    issuer = flavor.discover(ISSUER, options)
    assert (issuer.url, issuer.metadata.jwks_uri) == (ISSUER, JWKS_URI)


def test_discovered_issuer_verifies_tokens(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    options = IssuerOptions(
        fetcher=key_server, clock=timeline.clock, replay_store=AcceptAllReplays()
    )
    issuer = flavor.discover(ISSUER, options)
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"


def test_discovery_with_a_trailing_slash_requests_a_single_slash_path(flavor: Flavor) -> None:
    requested: list[str] = []
    document = {"issuer": ISSUER + "/", "jwks_uri": JWKS_URI}

    def fetcher(url: str) -> FetchResponse:
        requested.append(url)
        return FetchResponse(200, json.dumps(document).encode())

    flavor.discover(ISSUER + "/", IssuerOptions(fetcher=fetcher, replay_store=AcceptAllReplays()))
    assert requested == [DISCOVERY_URI]


def test_discovery_of_a_document_naming_another_issuer_is_refused(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    key_server.discovery_issuer = "https://evil.test"
    options = IssuerOptions(fetcher=key_server, clock=timeline.clock)
    with pytest.raises(IssuerMismatchError):
        flavor.discover(ISSUER, options)


@pytest.mark.parametrize("outcome", [FetchResponse(404, b""), FetchResponse(500, b"{}"), OSError()])
def test_discovery_that_fails_to_answer_is_a_discovery_error(
    flavor: Flavor, outcome: FetchResponse | OSError
) -> None:
    def fetcher(url: str) -> FetchResponse:
        if isinstance(outcome, OSError):
            raise outcome
        return outcome

    with pytest.raises(DiscoveryError):
        flavor.discover(ISSUER, IssuerOptions(fetcher=fetcher))


def test_discovery_over_http_is_refused_without_a_request(flavor: Flavor) -> None:
    requested: list[str] = []

    def fetcher(url: str) -> FetchResponse:
        requested.append(url)
        return FetchResponse(200, b"{}")

    with pytest.raises(ConfigurationError):
        flavor.discover("http://isis.test", IssuerOptions(fetcher=fetcher))
    assert requested == []


def test_discovery_over_http_is_allowed_when_insecure_requests_are_enabled(flavor: Flavor) -> None:
    document = {"issuer": "http://isis.test", "jwks_uri": "http://isis.test/jwks.json"}

    def fetcher(url: str) -> FetchResponse:
        return FetchResponse(200, json.dumps(document).encode())

    options = IssuerOptions(
        fetcher=fetcher, allow_insecure_requests=True, replay_store=AcceptAllReplays()
    )
    assert flavor.discover("http://isis.test", options).url == "http://isis.test"


def test_issuer_from_http_metadata_is_refused_by_default(flavor: Flavor) -> None:
    with pytest.raises(ConfigurationError):
        flavor.issuer(IssuerMetadata(issuer="http://isis.test", jwks_uri="https://isis.test/k"))


def test_issuer_with_an_http_key_set_address_is_refused_by_default(flavor: Flavor) -> None:
    with pytest.raises(ConfigurationError):
        flavor.issuer(IssuerMetadata(issuer=ISSUER, jwks_uri="http://isis.test/k"))


@pytest.mark.parametrize(
    "metadata", [{"issuer": "", "jwks_uri": JWKS_URI}, {"issuer": ISSUER, "jwks_uri": ""}]
)
def test_metadata_without_issuer_or_key_set_address_is_refused(
    flavor: Flavor, metadata: dict[str, str]
) -> None:
    with pytest.raises(ConfigurationError):
        flavor.issuer(IssuerMetadata(issuer=metadata["issuer"], jwks_uri=metadata["jwks_uri"]))


def test_sync_issuer_refuses_an_async_replay_store() -> None:
    class AsyncStore:
        async def remember(self, key: str, expires_at: datetime) -> bool:
            return True

    with pytest.raises(ConfigurationError):
        Issuer(
            IssuerMetadata(issuer=ISSUER, jwks_uri=JWKS_URI),
            IssuerOptions(replay_store=AsyncStore()),
        )


def document(**changes: Any) -> bytes:
    base: dict[str, Any] = {"issuer": ISSUER, "jwks_uri": JWKS_URI}
    base.update(changes)
    return json.dumps({k: v for k, v in base.items() if v is not Ellipsis}).encode()


def parse(body: bytes) -> IssuerMetadata:
    return parse_discovery_document(body, ISSUER, allow_insecure_requests=False)


def test_discovery_document_exposes_the_endpoints_it_names() -> None:
    metadata = parse(document(token_endpoint=f"{ISSUER}/token", userinfo_endpoint=f"{ISSUER}/me"))
    assert (metadata.token_endpoint, metadata.userinfo_endpoint, metadata.end_session_endpoint) == (
        f"{ISSUER}/token",
        f"{ISSUER}/me",
        "",
    )


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"nope",
        document(issuer=Ellipsis),
        document(jwks_uri=Ellipsis),
        document(jwks_uri=7),
        document(token_endpoint=7),
    ],
)
def test_malformed_discovery_document_is_a_discovery_error(body: bytes) -> None:
    with pytest.raises(DiscoveryError):
        parse(body)


def test_discovery_document_for_another_issuer_is_a_mismatch() -> None:
    with pytest.raises(IssuerMismatchError):
        parse(document(issuer="https://other.test"))


def test_discovery_document_with_an_http_endpoint_is_refused() -> None:
    with pytest.raises(ConfigurationError):
        parse(document(userinfo_endpoint="http://isis.test/me"))
