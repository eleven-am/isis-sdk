"""A LiteLLM ``custom_auth`` hook that verifies the isis gate's assertion.

Environment: ``ISIS_ISSUER`` is the issuer URL, ``ISIS_PUBLIC_ORIGIN`` the origin the gate serves.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from isis_sdk import Caller
from isis_sdk.aio import AsyncGate


def configure(gate: AsyncGate | None) -> None:
    """Set the gate the hook uses; None makes it build one from the environment on first use."""
    raise NotImplementedError


def build_user_auth(caller: Caller) -> Any:
    """Return LiteLLM's ``UserAPIKeyAuth`` for ``caller``, importing litellm on first use.

    ``user_id`` is the subject; the metadata holds scopes, groups, kind, credential and owner id.
    """
    raise NotImplementedError


def set_user_auth_builder(builder: Callable[[Caller], Any] | None) -> None:
    """Replace `build_user_auth`, for tests that run without litellm; None restores it."""
    raise NotImplementedError


async def user_api_key_auth(request: Any, api_key: str) -> Any:
    """Verify the request's assertion and return the user auth LiteLLM expects.

    Raises LiteLLM's ``ProxyException`` with the status of `isis_sdk.status_for` on any
    verification error.
    """
    raise NotImplementedError
