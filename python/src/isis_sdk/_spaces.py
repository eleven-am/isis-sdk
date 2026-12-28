"""The white space of rule D8: the set Go's ``unicode.IsSpace`` recognises."""

from __future__ import annotations

import re

_SPACE_CODES = (
    0x09,
    0x0A,
    0x0B,
    0x0C,
    0x0D,
    0x20,
    0x85,
    0xA0,
    0x1680,
    *range(0x2000, 0x200B),
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)
SPACE_CHARACTERS = "".join(chr(code) for code in _SPACE_CODES)
_SPACE_RUN = re.compile("[" + re.escape(SPACE_CHARACTERS) + "]+")


def split_fields(text: str) -> tuple[str, ...]:
    """Split ``text`` on runs of the white space Go's ``unicode.IsSpace`` recognises.

    Python's ``str.split`` also splits on U+001C to U+001F, which the isis contract does not.
    """
    return tuple(field for field in _SPACE_RUN.split(text) if field)


def trim_space(text: str) -> str:
    """Remove the white space of `split_fields` from both ends of ``text``."""
    return text.strip(SPACE_CHARACTERS)
