"""The asynchronous gate verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING

from isis_sdk._effects import run_async
from isis_sdk._gatecore import GateCore, build_gate_core, gate_verify, gate_verify_optional
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest

if TYPE_CHECKING:
    from isis_sdk._async_issuer import AsyncIssuer


class AsyncGate:
    """The asyncio counterpart of `isis_sdk.Gate`, created by `AsyncIssuer.gate`."""

    _issuer: AsyncIssuer
    _core: GateCore

    def __init__(self, issuer: AsyncIssuer, audience: str) -> None:
        """Bind a gate for ``audience`` to ``issuer``.

        Raises ``ConfigurationError`` as `Issuer.gate` does.
        """
        self._issuer = issuer
        self._core = build_gate_core(issuer._context, audience)

    @property
    def audience(self) -> str:
        """The canonical address assertions must be issued for."""
        return self._core.audience

    async def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request``; errors are those of `isis_sdk.Gate.verify`."""
        return await run_async(
            gate_verify(self._core, request), self._issuer._keys, self._issuer._replays
        )

    async def verify_optional(self, request: IncomingRequest) -> Caller | None:
        """Return the caller of ``request``, or None when anonymous.

        Errors are those of `isis_sdk.Gate.verify_optional`.
        """
        return await run_async(
            gate_verify_optional(self._core, request), self._issuer._keys, self._issuer._replays
        )
