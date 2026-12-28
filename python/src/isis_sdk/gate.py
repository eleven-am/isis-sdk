"""The synchronous gate verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING

from isis_sdk._effects import run
from isis_sdk._gatecore import GateCore, build_gate_core, gate_verify, gate_verify_optional
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest

if TYPE_CHECKING:
    from isis_sdk.issuer import Issuer


class Gate:
    """Verifies the signed assertion the isis gate forwards to one app.

    Created by `Issuer.gate`. Verify each request once: the assertion is single-use.
    """

    _issuer: Issuer
    _core: GateCore

    def __init__(self, issuer: Issuer, audience: str) -> None:
        """Bind a gate for ``audience`` to ``issuer``.

        Raises ``ConfigurationError`` as `Issuer.gate` does.
        """
        self._issuer = issuer
        self._core = build_gate_core(issuer._context, audience)

    @property
    def audience(self) -> str:
        """The canonical address assertions must be issued for."""
        return self._core.audience

    def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request``.

        Raises ``NoCredentialError`` without an assertion, ``InvalidTokenError`` subclasses for a
        bad one, and ``KeysUnavailableError`` or ``ReplayUnavailableError`` on an outage; see
        `status_for` for the HTTP status.
        """
        return run(gate_verify(self._core, request), self._issuer._keys, self._issuer._replays)

    def verify_optional(self, request: IncomingRequest) -> Caller | None:
        """Return the caller of ``request``, or None when the request is anonymous.

        Errors are those of `verify`, except that a missing assertion is anonymous, unless an
        identity header is present, which raises ``MalformedError``.
        """
        return run(
            gate_verify_optional(self._core, request), self._issuer._keys, self._issuer._replays
        )
