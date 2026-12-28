"""Strict JSON reading shared by every part of the SDK that parses untrusted documents."""

from __future__ import annotations

import json
import re
from typing import Any, NoReturn

MAX_NESTING_DEPTH_MESSAGE = "JSON nested too deeply"
JSON_WHITESPACE = " \t\n\r"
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


def _text_of(data: bytes) -> str:
    return SURROGATE_ESCAPES.sub(_replace_lone_surrogate, data.decode("utf-8"))


def loads_strict(data: bytes) -> Any:
    """Parse ``data`` as UTF-8 JSON, refusing NaN, Infinity and -Infinity.

    A lone surrogate escape (``\\ud800`` without its partner) reads as U+FFFD, as in Go.

    Raises ``ValueError`` for invalid UTF-8, invalid JSON, a refused constant or excessive nesting.
    """
    try:
        return json.loads(_text_of(data), parse_constant=_refuse_constant)
    except RecursionError as exc:
        raise ValueError(MAX_NESTING_DEPTH_MESSAGE) from exc


class JsonObject(dict[str, Any]):
    """A JSON object read by `loads_first_value`; the last of a repeated member name wins.

    ``duplicated`` is True when a member name appeared more than once directly in this object.
    """

    __slots__ = ("duplicated",)

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        super().__init__(pairs)
        self.duplicated = len(self) != len(pairs)


def loads_first_value(data: bytes) -> Any:
    """Parse the first JSON value of ``data`` and ignore whatever follows it, as Go's decoder does.

    Every object in the result is a `JsonObject`. Refuses NaN, Infinity and -Infinity and reads
    lone surrogate escapes as `loads_strict` does.

    Raises ``ValueError`` for invalid UTF-8, no complete first value, a refused constant or
    excessive nesting.
    """
    decoder = json.JSONDecoder(parse_constant=_refuse_constant, object_pairs_hook=JsonObject)
    text = _text_of(data)
    try:
        value, _ = decoder.raw_decode(text, len(text) - len(text.lstrip(JSON_WHITESPACE)))
    except RecursionError as exc:
        raise ValueError(MAX_NESTING_DEPTH_MESSAGE) from exc
    return value
