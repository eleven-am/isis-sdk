"""The framework-independent request the verifiers read, and header lookup helpers."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import TypeAlias

Headers: TypeAlias = Mapping[str, str] | Iterable[tuple[str, str]]


@dataclass(frozen=True, slots=True)
class IncomingRequest:
    """The parts of an HTTP request that verification reads.

    ``method`` is exact and case-sensitive. ``target`` is the request target as received,
    percent-encoded, either a path with an optional query or an absolute URL whose scheme and
    authority are ignored; it is never decoded. ``headers`` are matched case-insensitively and the
    first value of a name wins.
    """

    method: str
    target: str
    headers: Headers


def header_pairs(headers: Headers) -> Iterator[tuple[str, str]]:
    """Yield every (name, value) pair of ``headers``, whether a mapping or an iterable of pairs."""
    if isinstance(headers, Mapping):
        yield from headers.items()
        return
    yield from headers


def first_header(headers: Headers, name: str) -> str | None:
    """Return the first value of header ``name`` (case-insensitive), or None when absent.

    ``name`` must be lower-case.
    """
    for header_name, value in header_pairs(headers):
        if header_name.lower() == name:
            return value
    return None
