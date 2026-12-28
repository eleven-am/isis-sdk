"""The synchronous issuer: discovery, key loading, and the gate and resource verifiers."""

from __future__ import annotations

import threading

from isis_sdk._effects import KeySource
from isis_sdk._verify import VerifierContext
from isis_sdk.gate import Gate
from isis_sdk.options import IssuerMetadata, IssuerOptions
from isis_sdk.replay import ReplayStore
from isis_sdk.resource import Resource


class Issuer:
    """A trusted isis issuer for synchronous code.

    Holds the issuer's signing keys behind a lock and creates the verifiers that use them. Safe to
    share between threads.
    """

    _context: VerifierContext
    _keys: KeySource
    _replays: ReplayStore
    _lock: threading.Lock

    def __init__(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> None:
        """Create an issuer from known ``metadata``; performs no network access.

        Raises ``ConfigurationError`` for invalid options, a non-https issuer without
        ``allow_insecure_requests``, or an `AsyncReplayStore`.
        """
        raise NotImplementedError

    @classmethod
    def discover(cls, issuer_url: str, options: IssuerOptions | None = None) -> Issuer:
        """Fetch ``issuer_url``'s discovery document and create the issuer.

        Raises ``DiscoveryError``, ``IssuerMismatchError`` or ``ConfigurationError``.
        """
        raise NotImplementedError

    @property
    def url(self) -> str:
        """The issuer URL tokens must carry in ``iss``."""
        raise NotImplementedError

    @property
    def metadata(self) -> IssuerMetadata:
        """The metadata the issuer was created with."""
        raise NotImplementedError

    def ready(self) -> None:
        """Load the signing keys now. Raises ``KeysUnavailableError`` when that fails."""
        raise NotImplementedError

    def gate(self, audience: str) -> Gate:
        """Return a verifier for assertions forwarded to the app at ``audience``.

        Raises ``ConfigurationError`` when ``audience`` is empty, has no scheme or host, or carries
        user information.
        """
        raise NotImplementedError

    def resource(self, uri: str, *, audience: str | None = None) -> Resource:
        """Return a verifier for access tokens issued for the resource at ``uri``.

        ``audience`` overrides the audience derived from ``uri``. Raises ``ConfigurationError``
        when ``uri`` has no scheme or host.
        """
        raise NotImplementedError
