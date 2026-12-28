"""The sync and async flavours of the API, behind one set of methods the tests call."""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Any, cast

from isis_sdk import (
    Caller,
    Gate,
    IncomingRequest,
    Issuer,
    IssuerMetadata,
    IssuerOptions,
    Resource,
)
from isis_sdk.aio import AsyncGate, AsyncIssuer, AsyncResource

AnyIssuer = Issuer | AsyncIssuer
AnyGate = Gate | AsyncGate
AnyResource = Resource | AsyncResource


class Flavor(ABC):
    """Calls the public API of one flavour and returns plain results."""

    name: str

    @abstractmethod
    def issuer(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> AnyIssuer:
        """Construct an issuer from known metadata."""

    @abstractmethod
    def discover(self, issuer_url: str, options: IssuerOptions | None = None) -> AnyIssuer:
        """Construct an issuer by fetching its discovery document."""

    @abstractmethod
    def ready(self, issuer: AnyIssuer) -> None:
        """Load the issuer's keys."""

    @abstractmethod
    def gate(self, issuer: AnyIssuer, audience: str) -> AnyGate:
        """Create a gate verifier."""

    @abstractmethod
    def verify(self, gate: AnyGate, request: IncomingRequest) -> Caller:
        """Verify a request at the gate."""

    @abstractmethod
    def verify_optional(self, gate: AnyGate, request: IncomingRequest) -> Caller | None:
        """Verify a request at the gate where signing in is optional."""

    @abstractmethod
    def resource(self, issuer: AnyIssuer, uri: str, audience: str | None = None) -> AnyResource:
        """Create a resource verifier."""

    @abstractmethod
    def verify_resource(self, resource: AnyResource, request: IncomingRequest) -> Caller:
        """Verify the Authorization header of a request."""

    @abstractmethod
    def verify_authorization(self, resource: AnyResource, authorization: str | None) -> Caller:
        """Verify an Authorization header value."""

    @abstractmethod
    def close(self) -> None:
        """Release what the flavour holds."""


class SyncFlavor(Flavor):
    """Calls the synchronous classes directly."""

    name = "sync"

    def issuer(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> Issuer:
        return Issuer(metadata, options)

    def discover(self, issuer_url: str, options: IssuerOptions | None = None) -> Issuer:
        return Issuer.discover(issuer_url, options)

    def ready(self, issuer: AnyIssuer) -> None:
        cast(Issuer, issuer).ready()

    def gate(self, issuer: AnyIssuer, audience: str) -> Gate:
        return cast(Issuer, issuer).gate(audience)

    def verify(self, gate: AnyGate, request: IncomingRequest) -> Caller:
        return cast(Gate, gate).verify(request)

    def verify_optional(self, gate: AnyGate, request: IncomingRequest) -> Caller | None:
        return cast(Gate, gate).verify_optional(request)

    def resource(self, issuer: AnyIssuer, uri: str, audience: str | None = None) -> Resource:
        return cast(Issuer, issuer).resource(uri, audience=audience)

    def verify_resource(self, resource: AnyResource, request: IncomingRequest) -> Caller:
        return cast(Resource, resource).verify(request)

    def verify_authorization(self, resource: AnyResource, authorization: str | None) -> Caller:
        return cast(Resource, resource).verify_authorization(authorization)

    def close(self) -> None:
        """Hold nothing, so release nothing."""


class AsyncFlavor(Flavor):
    """Runs the asynchronous classes on one event loop for the whole test.

    One loop keeps every ``asyncio.Lock`` bound to the loop that uses it.
    """

    name = "async"

    def __init__(self) -> None:
        self._runner = asyncio.Runner()

    def run(self, awaitable: Any) -> Any:
        """Run ``awaitable`` to completion on this flavour's loop."""
        return self._runner.run(awaitable)

    def issuer(self, metadata: IssuerMetadata, options: IssuerOptions | None = None) -> AsyncIssuer:
        return AsyncIssuer(metadata, options)

    def discover(self, issuer_url: str, options: IssuerOptions | None = None) -> AsyncIssuer:
        return cast(AsyncIssuer, self.run(AsyncIssuer.discover(issuer_url, options)))

    def ready(self, issuer: AnyIssuer) -> None:
        self.run(cast(AsyncIssuer, issuer).ready())

    def gate(self, issuer: AnyIssuer, audience: str) -> AsyncGate:
        return cast(AsyncIssuer, issuer).gate(audience)

    def verify(self, gate: AnyGate, request: IncomingRequest) -> Caller:
        return cast(Caller, self.run(cast(AsyncGate, gate).verify(request)))

    def verify_optional(self, gate: AnyGate, request: IncomingRequest) -> Caller | None:
        return cast(Caller | None, self.run(cast(AsyncGate, gate).verify_optional(request)))

    def resource(self, issuer: AnyIssuer, uri: str, audience: str | None = None) -> AsyncResource:
        return cast(AsyncIssuer, issuer).resource(uri, audience=audience)

    def verify_resource(self, resource: AnyResource, request: IncomingRequest) -> Caller:
        return cast(Caller, self.run(cast(AsyncResource, resource).verify(request)))

    def verify_authorization(self, resource: AnyResource, authorization: str | None) -> Caller:
        return cast(
            Caller, self.run(cast(AsyncResource, resource).verify_authorization(authorization))
        )

    def close(self) -> None:
        """Close the event loop."""
        self._runner.close()
