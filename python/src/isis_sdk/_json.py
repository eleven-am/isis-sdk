"""Strict JSON reading shared by every part of the SDK that parses untrusted documents."""

from __future__ import annotations

import json
import re
from typing import Any, NoReturn

MAX_NESTING_DEPTH_MESSAGE = "JSON nested too deeply"
REPLACEMENT_ESCAPE = "\\ufffd"
SURROGATE_ESCAPES = re.compile(
    r"\\(?:(?P<pair>u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})"
    r"|(?P<lone>u[dD][89a-fA-F][0-9a-fA-F]{2})|.)",
    re.DOTALL,
)


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not valid JSON")


def _replace_lone_surrogate(match: re.Match[str]) -> str:
    return REPLACEMENT_ESCAPE if match.group("lone") else match.group(0)


def loads_strict(data: bytes) -> Any:
    """Parse ``data`` as UTF-8 JSON, refusing NaN, Infinity and -Infinity.

    A lone surrogate escape (``\\ud800`` without its partner) reads as U+FFFD, as in Go.

    Raises ``ValueError`` for invalid UTF-8, invalid JSON, a refused constant or excessive nesting.
    """
    try:
        text = SURROGATE_ESCAPES.sub(_replace_lone_surrogate, data.decode("utf-8"))
        return json.loads(text, parse_constant=_refuse_constant)
    except RecursionError as exc:
        raise ValueError(MAX_NESTING_DEPTH_MESSAGE) from exc
