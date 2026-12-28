"""Strict JSON reading shared by every part of the SDK that parses untrusted documents."""

from __future__ import annotations

import json
from typing import Any, NoReturn

MAX_NESTING_DEPTH_MESSAGE = "JSON nested too deeply"


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not valid JSON")


def loads_strict(data: bytes) -> Any:
    """Parse ``data`` as UTF-8 JSON, refusing NaN, Infinity and -Infinity.

    Raises ``ValueError`` for invalid UTF-8, invalid JSON, a refused constant or excessive nesting.
    """
    try:
        return json.loads(data.decode("utf-8"), parse_constant=_refuse_constant)
    except RecursionError as exc:
        raise ValueError(MAX_NESTING_DEPTH_MESSAGE) from exc
