"""Issuer metadata and options, and the parsing of the discovery document."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from isis_sdk._json import loads_strict
from isis_sdk.errors import ConfigurationError, DiscoveryError, IssuerMismatchError
from isis_sdk.fetch import HTTP_OK, Fetcher, FetchResponse, UrllibFetcher

if TYPE_CHECKING:
    from isis_sdk.replay import AsyncReplayStore, ReplayStore

MAX_LEEWAY = timedelta(seconds=30)
DEFAULT_KEY_MAX_AGE = timedelta(minutes=5)
DEFAULT_KEY_REFETCH_INTERVAL = timedelta(seconds=30)
DEFAULT_KEY_EXPIRY = timedelta(minutes=10)
DISCOVERY_PATH = "/.well-known/openid-configuration"
ENDPOINT_FIELDS = (
    "token_endpoint",
    "backchannel_authentication_endpoint",
    "introspection_endpoint",
    "authorization_endpoint",
    "end_session_endpoint",
    "userinfo_endpoint",
)


def system_clock() -> datetime:
    """Return the current time as an aware UTC ``datetime``; the SDK's default clock."""
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True, kw_only=True)
class IssuerMetadata:
    """The parts of the discovery document the SDK uses.

    ``issuer`` and ``jwks_uri`` are required.
    """

    issuer: str
    jwks_uri: str
    token_endpoint: str = ""
    backchannel_authentication_endpoint: str = ""
    backchannel_token_delivery_modes: tuple[str, ...] = ()
    introspection_endpoint: str = ""
    authorization_endpoint: str = ""
    end_session_endpoint: str = ""
    userinfo_endpoint: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class IssuerOptions:
    """Settings of an issuer; `validate_options` rejects invalid combinations.

    ``leeway`` is the clock tolerance, 0 to 30 seconds. ``clock`` returns aware UTC time and
    defaults to the system clock. ``fetcher`` defaults to a new `UrllibFetcher`. ``replay_store``
    defaults to the process-wide store. Keys are reloaded after ``key_max_age``, an unknown key
    id triggers at most one reload per ``key_refetch_interval``, and a held key set is used during
    an outage for at most ``key_expiry`` after its last successful load.
    """

    leeway: timedelta = MAX_LEEWAY
    clock: Callable[[], datetime] | None = None
    fetcher: Fetcher = field(default_factory=UrllibFetcher)
    replay_store: ReplayStore | AsyncReplayStore | None = None
    allow_insecure_requests: bool = False
    key_max_age: timedelta = DEFAULT_KEY_MAX_AGE
    key_refetch_interval: timedelta = DEFAULT_KEY_REFETCH_INTERVAL
    key_expiry: timedelta = DEFAULT_KEY_EXPIRY


def validate_options(options: IssuerOptions) -> None:
    """Check ``options`` for consistency.

    Raises ``ConfigurationError`` when ``leeway`` is outside 0 to 30 seconds, ``key_max_age`` is
    shorter than ``key_refetch_interval``, ``key_expiry`` is shorter than ``key_max_age``, or
    ``fetcher`` is not callable.
    """
    if not callable(options.fetcher):
        raise ConfigurationError(detail="fetcher must be callable")
    if not timedelta(0) <= options.leeway <= MAX_LEEWAY:
        raise ConfigurationError(detail="leeway must be between 0 and 30 seconds")
    if options.key_max_age < options.key_refetch_interval:
        raise ConfigurationError(detail="key_max_age must not be shorter than key_refetch_interval")
    if options.key_expiry < options.key_max_age:
        raise ConfigurationError(detail="key_expiry must not be shorter than key_max_age")


def discovery_url(issuer_url: str) -> str:
    """Return the address of the discovery document of ``issuer_url``."""
    return issuer_url.rstrip("/") + DISCOVERY_PATH


def require_https(url: str, what: str, *, allow_insecure_requests: bool) -> None:
    """Raise ``ConfigurationError`` when ``url`` is not https and insecure requests are refused."""
    if not allow_insecure_requests and urlsplit(url).scheme.lower() != "https":
        raise ConfigurationError(detail=f"{what} must use https: {url}")


def validate_metadata(metadata: IssuerMetadata, *, allow_insecure_requests: bool) -> None:
    """Check that ``metadata`` names an issuer and key set, and that every address is https.

    Raises ``ConfigurationError`` otherwise; http addresses are accepted with
    ``allow_insecure_requests``.
    """
    if not metadata.issuer or not metadata.jwks_uri:
        raise ConfigurationError(detail="the issuer metadata needs an issuer and a jwks_uri")
    require_https(
        metadata.issuer, "the issuer URL", allow_insecure_requests=allow_insecure_requests
    )
    addresses = {"jwks_uri": metadata.jwks_uri}
    for name in ENDPOINT_FIELDS:
        if getattr(metadata, name):
            addresses[name] = getattr(metadata, name)
    for name, address in addresses.items():
        require_https(address, name, allow_insecure_requests=allow_insecure_requests)


def _text_member(document: dict[str, Any], name: str) -> str:
    value = document.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise DiscoveryError(detail=f"{name} is not a string")
    return value


def parse_discovery_document(
    body: bytes, issuer_url: str, *, allow_insecure_requests: bool
) -> IssuerMetadata:
    """Parse and validate a discovery document fetched for ``issuer_url``.

    Raises ``DiscoveryError`` for bad JSON, a missing ``issuer`` or ``jwks_uri``, or a member of
    the wrong type; ``IssuerMismatchError`` when ``issuer`` differs from ``issuer_url``; and
    ``ConfigurationError`` when an endpoint is not https and insecure requests are not allowed.
    """
    try:
        document = loads_strict(body)
    except ValueError as exc:
        raise DiscoveryError(detail=f"discovery document unreadable: {exc}") from exc
    if not isinstance(document, dict):
        raise DiscoveryError(detail="the discovery document is not a JSON object")
    issuer = _text_member(document, "issuer")
    if not issuer:
        raise DiscoveryError(detail="the discovery document has no issuer")
    if issuer != issuer_url:
        raise IssuerMismatchError(detail=f"the document of {issuer_url} names {issuer}")
    jwks_uri = _text_member(document, "jwks_uri")
    if not jwks_uri:
        raise DiscoveryError(detail="the discovery document has no jwks_uri")
    delivery = document.get("backchannel_token_delivery_modes_supported")
    modes = (
        tuple(mode for mode in delivery if isinstance(mode, str))
        if isinstance(delivery, list)
        else ()
    )
    metadata = IssuerMetadata(
        issuer=issuer,
        jwks_uri=jwks_uri,
        backchannel_token_delivery_modes=modes,
        **{name: _text_member(document, name) for name in ENDPOINT_FIELDS},
    )
    validate_metadata(metadata, allow_insecure_requests=allow_insecure_requests)
    return metadata


def metadata_from_fetch(
    outcome: FetchResponse | OSError, issuer_url: str, *, allow_insecure_requests: bool
) -> IssuerMetadata:
    """Turn the outcome of fetching the discovery document of ``issuer_url`` into metadata.

    Raises ``DiscoveryError`` when the fetch failed or answered anything but 200, and the errors of
    `parse_discovery_document` otherwise.
    """
    if isinstance(outcome, OSError):
        raise DiscoveryError(detail=f"discovery of {issuer_url} failed: {outcome}")
    if outcome.status != HTTP_OK:
        raise DiscoveryError(detail=f"the discovery endpoint answered {outcome.status}")
    return parse_discovery_document(
        outcome.body, issuer_url, allow_insecure_requests=allow_insecure_requests
    )
