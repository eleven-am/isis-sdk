"""The synchronous resource verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING

from isis_sdk._effects import run
from isis_sdk._resourcecore import ResourceCore, build_resource_core, resource_verify
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest, first_header

if TYPE_CHECKING:
    from isis_sdk.issuer import Issuer


class Resource:
    """Verifies isis access tokens presented as ``Authorization: Bearer`` to one resource.

    Created by `Issuer.resource`.
    """

    _issuer: Issuer
    _core: ResourceCore

    def __init__(self, issuer: Issuer, uri: str, audience: str | None) -> None:
        """Bind a resource verifier to ``issuer``.

        Raises ``ConfigurationError`` as `Issuer.resource` does.
        """
        self._issuer = issuer
        self._core = build_resource_core(issuer._context, uri, audience)

    @property
    def audience(self) -> str:
        """The audience access tokens must carry."""
        return self._core.audience

    def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request`` from its ``Authorization`` header.

        Errors are those of `verify_authorization`.
        """
        return self.verify_authorization(first_header(request.headers, "authorization"))

    def verify_authorization(self, authorization: str | None) -> Caller:
        """Return the caller of an ``Authorization`` header value.

        Raises ``NoCredentialError`` without a bearer token, ``InvalidTokenError`` subclasses for a
        bad token (``SenderConstrainedError`` for a DPoP-bound one), and ``KeysUnavailableError``
        on a key outage.
        """
        steps = resource_verify(self._core, authorization)
        return run(steps, self._issuer._keys, self._issuer._replays)
