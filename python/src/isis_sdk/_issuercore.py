"""What the sync and async issuers share: resolving settings and preparing discovery."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import NamedTuple

from isis_sdk._jws import ALGORITHM_RS256
from isis_sdk._keys import KeyState
from isis_sdk._verify import VerifierContext
from isis_sdk.fetch import Fetcher, FetchResponse, UrllibFetcher
from isis_sdk.options import (
    IssuerMetadata,
    IssuerOptions,
    discovery_url,
    metadata_from_fetch,
    require_https,
    system_clock,
    validate_metadata,
    validate_options,
)
from isis_sdk.replay import AsyncReplayStore, ReplayStore, process_replay_store


class _Resolved(NamedTuple):
    options: IssuerOptions
    fetcher: Fetcher


def _resolved(options: IssuerOptions | None) -> _Resolved:
    settings = options or IssuerOptions()
    validate_options(settings)
    fetcher = settings.fetcher or UrllibFetcher()
    return _Resolved(options=replace(settings, fetcher=fetcher), fetcher=fetcher)


@dataclass(frozen=True, slots=True)
class IssuerSettings:
    """The validated settings of an issuer, ready to build its parts from."""

    context: VerifierContext
    fetcher: Fetcher
    keys: KeyState
    replays: ReplayStore | AsyncReplayStore


def resolve_settings(metadata: IssuerMetadata, options: IssuerOptions | None) -> IssuerSettings:
    """Validate ``options`` and ``metadata`` and fill in every default.

    Raises ``ConfigurationError`` for invalid options or metadata.
    """
    settings, fetcher = _resolved(options)
    validate_metadata(metadata, allow_insecure_requests=settings.allow_insecure_requests)
    clock = settings.clock or system_clock
    return IssuerSettings(
        context=VerifierContext(
            issuer_url=metadata.issuer,
            algorithms=(ALGORITHM_RS256,),
            leeway=settings.leeway,
            clock=clock,
        ),
        fetcher=fetcher,
        keys=KeyState(
            max_age=settings.key_max_age,
            refetch_interval=settings.key_refetch_interval,
            expiry=settings.key_expiry,
        ),
        replays=settings.replay_store or process_replay_store(clock),
    )


@dataclass(frozen=True, slots=True)
class DiscoveryRequest:
    """A validated request for an issuer's discovery document."""

    issuer_url: str
    url: str
    fetcher: Fetcher
    options: IssuerOptions

    def metadata_from(self, outcome: FetchResponse | OSError) -> IssuerMetadata:
        """Turn the outcome of fetching ``url`` into the issuer's metadata.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        return metadata_from_fetch(
            outcome,
            self.issuer_url,
            allow_insecure_requests=self.options.allow_insecure_requests,
        )


def prepare_discovery(issuer_url: str, options: IssuerOptions | None) -> DiscoveryRequest:
    """Validate ``options`` and ``issuer_url`` and describe the discovery request to make.

    Raises ``ConfigurationError`` for invalid options or a non-https issuer URL.
    """
    settings, fetcher = _resolved(options)
    require_https(
        issuer_url, "the issuer URL", allow_insecure_requests=settings.allow_insecure_requests
    )
    return DiscoveryRequest(
        issuer_url=issuer_url,
        url=discovery_url(issuer_url),
        fetcher=fetcher,
        options=settings,
    )
