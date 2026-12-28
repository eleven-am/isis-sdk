"""The asynchronous gate verifier."""

from __future__ import annotations

from isis_sdk._effects import AsyncVerification, run_async
from isis_sdk._gatecore import GateCore, build_gate_core, gate_verify, gate_verify_optional
from isis_sdk.caller import Caller
from isis_sdk.request import IncomingRequest


class AsyncGate:
    """The asyncio counterpart of `isis_sdk.Gate`, created by `AsyncIssuer.gate`."""

    _verification: AsyncVerification
    _core: GateCore

    def __init__(self, verification: AsyncVerification, audience: str) -> None:
        """Bind a gate for ``audience`` to the issuer's ``verification``.

        Raises ``ConfigurationError`` as `Issuer.gate` does.
        """
        self._verification = verification
        self._core = build_gate_core(verification.context, audience)

    @property
    def audience(self) -> str:
        """The canonical address assertions must be issued for."""
        return self._core.audience

    async def verify(self, request: IncomingRequest) -> Caller:
        """Return the caller of ``request``; errors are those of `isis_sdk.Gate.verify`."""
        return await run_async(gate_verify(self._core, request), self._verification)

    async def verify_optional(self, request: IncomingRequest) -> Caller | None:
        """Return the caller of ``request``, or None when anonymous.

        Errors are those of `isis_sdk.Gate.verify_optional`.
        """
        return await run_async(gate_verify_optional(self._core, request), self._verification)
