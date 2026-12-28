"""Issuer metadata and options, and the parsing of the discovery document."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from isis_sdk.fetch import Fetcher
from isis_sdk.replay import AsyncReplayStore, ReplayStore

MAX_LEEWAY = timedelta(seconds=30)
DEFAULT_KEY_MAX_AGE = timedelta(minutes=5)
DEFAULT_KEY_REFETCH_INTERVAL = timedelta(seconds=30)
DEFAULT_KEY_EXPIRY = timedelta(minutes=10)


@dataclass(frozen=True, slots=True, kw_only=True)
class IssuerMetadata:
    """The parts of the discovery document the SDK uses.

    ``issuer`` and ``jwks_uri`` are required.
    """

    issuer: str
    jwks_uri: str
    token_endpoint: str = ""
    introspection_endpoint: str = ""
    authorization_endpoint: str = ""
    end_session_endpoint: str = ""
    userinfo_endpoint: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class IssuerOptions:
    """Settings of an issuer; `validate_options` rejects invalid combinations.

    ``leeway`` is the clock tolerance, 0 to 30 seconds. ``clock`` returns aware UTC time and
    defaults to the system clock. ``fetcher`` defaults to `UrllibFetcher`. ``replay_store`` defaults
    to the process-wide store. Keys are reloaded after ``key_max_age``, an unknown key id triggers
    at most one reload per ``key_refetch_interval``, and a held key set is used during an outage
    for at most ``key_expiry`` after its last successful load.
    """

    leeway: timedelta = MAX_LEEWAY
    clock: Callable[[], datetime] | None = None
    fetcher: Fetcher | None = None
    replay_store: ReplayStore | AsyncReplayStore | None = None
    allow_insecure_requests: bool = False
    key_max_age: timedelta = DEFAULT_KEY_MAX_AGE
    key_refetch_interval: timedelta = DEFAULT_KEY_REFETCH_INTERVAL
    key_expiry: timedelta = DEFAULT_KEY_EXPIRY


def validate_options(options: IssuerOptions) -> None:
    """Check ``options`` for consistency.

    Raises ``ConfigurationError`` when ``leeway`` is outside 0 to 30 seconds, ``key_max_age`` is
    shorter than ``key_refetch_interval``, or ``key_expiry`` is shorter than ``key_max_age``.
    """
    raise NotImplementedError


def parse_discovery_document(
    body: bytes, issuer_url: str, *, allow_insecure_requests: bool
) -> IssuerMetadata:
    """Parse and validate a discovery document fetched for ``issuer_url``.

    Raises ``DiscoveryError`` for bad JSON, a missing ``issuer`` or ``jwks_uri``, or a member of
    the wrong type; ``IssuerMismatchError`` when ``issuer`` differs from ``issuer_url``; and
    ``ConfigurationError`` when an endpoint is not https and insecure requests are not allowed.
    """
    raise NotImplementedError
