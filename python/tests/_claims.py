"""Shared payloads and helpers for the claim decoding tests."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest

from isis_sdk._decode import caller_from, decode_claims
from isis_sdk.caller import Caller, Credential
from isis_sdk.errors import MalformedError

NO_FALLBACK = None


def user_payload(**overrides: Any) -> dict[str, Any]:
    """A valid user payload with ``overrides`` applied."""
    payload: dict[str, Any] = {
        "sub": "user-1",
        "subject_type": "user",
        "credential": "session",
        "jti": "token-1",
        "exp": 1893456000,
    }
    payload.update(overrides)
    return payload


def build(payload: dict[str, Any], fallback: Credential | None = NO_FALLBACK) -> Caller:
    """Decode ``payload`` and build its caller."""
    return caller_from(decode_claims(payload), payload["exp"], fallback)


def at(seconds: int) -> datetime:
    """The instant ``seconds`` after the epoch."""
    return datetime.fromtimestamp(seconds, UTC)


@contextmanager
def refused() -> Iterator[None]:
    """Expect a MalformedError with the stable reason "malformed" and a readable detail."""
    with pytest.raises(MalformedError) as raised:
        yield
    assert raised.value.reason == "malformed", f"reason {raised.value.reason!r}"
    assert raised.value.detail, "the detail names what is wrong"
