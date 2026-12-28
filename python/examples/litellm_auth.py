"""A LiteLLM ``custom_auth`` hook that verifies the isis gate's assertion.

Environment: ``ISIS_ISSUER`` is the issuer URL, ``ISIS_PUBLIC_ORIGIN`` the origin the gate serves.
LiteLLM calls ``user_api_key_auth(request=..., api_key=...)``; point ``custom_auth`` in its config
at this module's ``user_api_key_auth``.

The first request discovers the issuer; requests that arrive meanwhile share that attempt's
outcome. A failure answers 503 to all of them, and the next request after it tries again. The
assertion store is in memory, so with several LiteLLM workers pass a shared
``IssuerOptions(replay_store=...)`` to ``AsyncIssuer.discover``: otherwise one assertion can be
replayed once against each worker that has not seen it (the README shows a Redis store).
"""

from __future__ import annotations

import asyncio
import importlib
import os
from typing import Any

from isis_sdk import Caller, IncomingRequest, IsisError, status_for
from isis_sdk.aio import AsyncGate, AsyncIssuer
from isis_sdk.errors import HTTP_SERVICE_UNAVAILABLE

ISSUER_VARIABLE = "ISIS_ISSUER"
PUBLIC_ORIGIN_VARIABLE = "ISIS_PUBLIC_ORIGIN"
LITELLM_TYPES_MODULE = "litellm.proxy._types"
ERROR_TYPE = "auth_error"

_gate: AsyncGate | None = None
_discovery: asyncio.Future[AsyncGate] | None = None


def configure(gate: AsyncGate | None) -> None:
    """Set the gate the hook uses; None makes it build one from the environment on first use."""
    global _gate
    _gate = gate


def build_user_auth(caller: Caller) -> Any:
    """Return LiteLLM's ``UserAPIKeyAuth`` for ``caller``, importing litellm on first use.

    ``user_id`` is the subject; the metadata holds scopes, groups, kind, credential and owner id.
    """
    user_api_key_auth_type = importlib.import_module(LITELLM_TYPES_MODULE).UserAPIKeyAuth
    return user_api_key_auth_type(user_id=caller.subject, metadata=_caller_metadata(caller))


async def user_api_key_auth(request: Any, api_key: str) -> Any:
    """Verify the request's assertion and return the user auth LiteLLM expects.

    ``api_key`` is LiteLLM's bearer key and is not used: the gate's assertion is the credential.
    Raises LiteLLM's ``ProxyException``: 503 when the issuer cannot be discovered or the
    environment is incomplete, else the status of `isis_sdk.status_for` for a refused credential.
    """
    gate = await _current_gate()
    try:
        caller = await gate.verify(_incoming_request(request))
    except IsisError as error:
        raise _proxy_exception(
            f"isis refused the credential: {error.reason}", status_for(error)
        ) from error
    return build_user_auth(caller)


async def _current_gate() -> AsyncGate:
    global _discovery
    if _gate is not None:
        return _gate
    if _discovery is None:
        _discovery = asyncio.ensure_future(_discover_and_keep_gate())
    return await asyncio.shield(_discovery)


async def _discover_and_keep_gate() -> AsyncGate:
    global _gate, _discovery
    try:
        _gate = await _discover_gate()
        return _gate
    finally:
        _discovery = None


async def _discover_gate() -> AsyncGate:
    issuer_url = _required_setting(ISSUER_VARIABLE)
    public_origin = _required_setting(PUBLIC_ORIGIN_VARIABLE)
    try:
        issuer = await AsyncIssuer.discover(issuer_url)
        return issuer.gate(public_origin)
    except IsisError as error:
        raise _proxy_exception(
            f"isis is unavailable: {error.reason}", HTTP_SERVICE_UNAVAILABLE
        ) from error


def _required_setting(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise _proxy_exception(
            f"isis is not configured: {name} is not set", HTTP_SERVICE_UNAVAILABLE
        )
    return value


def _incoming_request(request: Any) -> IncomingRequest:
    raw_path = request.scope.get("raw_path") or request.url.path.encode()
    return IncomingRequest(
        method=request.method, target=raw_path.decode("latin-1"), headers=request.headers.items()
    )


def _caller_metadata(caller: Caller) -> dict[str, Any]:
    return {
        "scopes": list(caller.scopes),
        "groups": list(caller.groups),
        "kind": str(caller.kind),
        "credential": str(caller.credential),
        "owner_id": caller.service.owner_id if caller.service else "",
    }


def _proxy_exception(message: str, status: int) -> Exception:
    exception_type = importlib.import_module(LITELLM_TYPES_MODULE).ProxyException
    exception: Exception = exception_type(message=message, type=ERROR_TYPE, param=None, code=status)
    return exception
