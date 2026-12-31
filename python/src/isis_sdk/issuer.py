"""The synchronous issuer: discovery, key loading, and the gate and resource verifiers."""

from __future__ import annotations

import inspect
from typing import cast

from isis_sdk._effects import ASYNC_REPLAY_STORE, Verification
from isis_sdk._issuercore import prepare_discovery, resolve_settings
from isis_sdk._keycache import KeyCache
from isis_sdk.errors import ConfigurationError
from isis_sdk.fetch import try_fetch
from isis_sdk.gate import Gate
from isis_sdk.options import IssuerMetadata, IssuerOptions
from isis_sdk.replay import ReplayStore
from isis_sdk.resource import Resource
from isis_sdk.service import ServiceClient
from isis_sdk.service_auth import (
    ClientSecret,
    PostForm,
    PrivateKey,
    PrivateSigningKey,
    ServiceAuthentication,
)


class Issuer:
    """A trusted isis issuer for synchronous code.

    Holds the issuer's signing keys behind a lock and creates the verifiers that use them. Safe to
    share between threads.
    """

    _verification: Verification
    _keys: KeyCache

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options, a non-https issuer without
        ``allow_insecure_requests``, or an `AsyncReplayStore`.
        """
        settings = resolve_settings(metadata, options)
        if inspect.iscoroutinefunction(settings.replays.remember):
            raise ConfigurationError(detail=ASYNC_REPLAY_STORE)
        self._metadata = metadata
        self._keys = KeyCache(metadata.jwks_uri, settings.fetcher, settings.keys)
        self._verification = Verification(
            context=settings.context, keys=self._keys, replays=cast(ReplayStore, settings.replays)
        )

    @classmethod
    def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> Issuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        request = prepare_discovery(issuer_url, options)
        metadata = request.metadata_from(try_fetch(request.options.fetcher, request.url))
        return cls(metadata, request.options)

    @property
    def url(self) -> str:
        """The issuer URL tokens must carry in ``iss``."""
        return self._metadata.issuer

    @property
    def metadata(self) -> IssuerMetadata:
        """The metadata the issuer was created with."""
        return self._metadata

    def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        self._keys.held()

    def gate(self, audience: str) -> Gate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        return Gate(self._verification, audience)

    def resource(self, uri: str, *, audience: str | None = None) -> Resource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        return Resource(self._verification, uri, audience)

    def service(
        self,
        client_id: str,
        auth: ClientSecret | PrivateKey,
        *,
        post_form: PostForm | None = None,
        dpop_key: PrivateSigningKey | None = None,
    ) -> ServiceClient:
        """Create a service client for Streams ticket requests."""
        clock = self._verification.context.clock
        authentication = ServiceAuthentication(
            self._metadata, clock, client_id, auth, dpop_key=dpop_key
        )
        return ServiceClient(authentication, clock, post_form)
