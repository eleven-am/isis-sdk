"""The asynchronous issuer: discovery, key loading, and the async gate and resource verifiers."""

from __future__ import annotations

import asyncio

from isis_sdk._async_gate import AsyncGate
from isis_sdk._async_resource import AsyncResource
from isis_sdk._effects import AsyncVerification
from isis_sdk._issuercore import prepare_discovery, resolve_settings
from isis_sdk._keycache import AsyncKeyCache
from isis_sdk.approval_client import ApprovalClient
from isis_sdk.fetch import UrllibFetcher, try_fetch
from isis_sdk.options import IssuerMetadata, IssuerOptions
from isis_sdk.service import AsyncServiceClient
from isis_sdk.service_auth import (
    AsyncPostForm,
    ClientSecret,
    PrivateKey,
    PrivateSigningKey,
    ServiceAuthentication,
)


class AsyncIssuer:
    """A trusted isis issuer for asyncio code.

    Mirrors `isis_sdk.Issuer`. Key downloads run the fetcher in a worker thread as one shared
    task, so a burst of unknown key ids causes a single download and a cancelled caller does not
    cancel it. Bound to the event loop that first awaits it.
    """

    _verification: AsyncVerification
    _keys: AsyncKeyCache

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options or a non-https issuer without
        ``allow_insecure_requests``.
        """
        settings = resolve_settings(metadata, options)
        self._metadata = metadata
        self._keys = AsyncKeyCache(metadata.jwks_uri, settings.fetcher, settings.keys)
        self._verification = AsyncVerification(
            context=settings.context, keys=self._keys, replays=settings.replays
        )

    @classmethod
    async def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> AsyncIssuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        request = prepare_discovery(issuer_url, options)
        outcome = await asyncio.to_thread(try_fetch, request.options.fetcher, request.url)
        return cls(request.metadata_from(outcome), request.options)

    @property
    def url(self) -> str:
        """The issuer URL tokens must carry in ``iss``."""
        return self._metadata.issuer

    @property
    def metadata(self) -> IssuerMetadata:
        """The metadata the issuer was created with."""
        return self._metadata

    async def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        await self._keys.held()

    def gate(self, audience: str) -> AsyncGate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        return AsyncGate(self._verification, audience)

    def resource(self, uri: str, *, audience: str | None = None) -> AsyncResource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        return AsyncResource(self._verification, uri, audience)

    def service(
        self,
        client_id: str,
        auth: ClientSecret | PrivateKey,
        *,
        post_form: AsyncPostForm | None = None,
        dpop_key: PrivateSigningKey | None = None,
    ) -> AsyncServiceClient:
        """Create a service client for Streams ticket requests."""
        clock = self._verification.context.clock
        authentication = ServiceAuthentication(
            self._metadata, clock, client_id, auth, dpop_key=dpop_key
        )
        return AsyncServiceClient(authentication, clock, post_form)

    def approvals(
        self,
        client_id: str,
        auth: ClientSecret | PrivateKey,
        *,
        dpop_key: PrivateSigningKey,
        post_form: AsyncPostForm | None = None,
        require_passkey: bool = False,
    ) -> ApprovalClient:
        """Use CIBA with the resource's persistent proof key and optional passkey requirement."""
        authentication = ServiceAuthentication(
            self._metadata, self._verification.context.clock, client_id, auth, dpop_key=dpop_key
        )
        send = post_form or UrllibFetcher().post_form_async
        return ApprovalClient(
            self._metadata,
            self._verification,
            authentication,
            send,
            require_passkey=require_passkey,
        )
