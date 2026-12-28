"""Request targets and origins: normalisation and canonical forms."""

from __future__ import annotations

import re

_TARGET_PARTS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)")
_ORIGIN_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*")
_UNRESERVED = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" + b"-._~")
_PATH_PUNCTUATION = frozenset(b"!$&'()*+,;=:@/")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_PERCENT = ord("%")
_ESCAPE_LENGTH = 3
_DEFAULT_PORTS = {"http": "80"}
_DEFAULT_PORT = "443"


def normalized_target(target: str) -> str:
    """Return ``target`` in the canonical form used to compare ``htu`` with the request URL.

    Scheme and host are lower-cased, the default port is dropped, and the query and fragment are
    removed; the escaped path is kept as is. Returns "" when ``target`` cannot be normalised.
    """
    parts = _TARGET_PARTS.match(target)
    if parts is None:
        return ""
    scheme = parts.group(1).lower()
    authority = _normalized_authority(scheme, parts.group(2))
    path = _normalized_path(parts.group(3))
    if authority is None or path is None:
        return ""
    return f"{scheme}://{authority}{path}"


def request_path(target: str) -> str:
    """Return the escaped path of a request target, without query or fragment.

    The target is a path with an optional query, or an absolute URL whose scheme and authority are
    ignored. Returns "" when no path can be read.
    """
    path = _ORIGIN_PREFIX.sub("", target, count=1)
    cut = re.search(r"[?#]", path)
    return path[: cut.start()] if cut else path


def canonical_origin(origin: str) -> str:
    """Return the scheme and host of ``origin``, lower-cased, with the default port dropped.

    Returns "" when ``origin`` has no scheme or host.
    """
    parts = _TARGET_PARTS.match(origin.rstrip("/"))
    if parts is None:
        return ""
    scheme = parts.group(1).lower()
    authority = _normalized_authority(scheme, parts.group(2))
    return "" if authority is None else f"{scheme}://{authority}"


def canonical_address_of(uri: str) -> str:
    """Return the canonical address of ``uri``: origin as `canonical_origin`, plus the escaped path.

    Returns "" when ``uri`` has no scheme or host.
    """
    trimmed = uri.rstrip("/")
    origin = canonical_origin(trimmed)
    parts = _TARGET_PARTS.match(trimmed)
    if not origin or parts is None:
        return ""
    return origin + parts.group(3)


def has_userinfo(uri: str) -> bool:
    """Return True when the authority of the absolute URL ``uri`` carries user information."""
    parts = _TARGET_PARTS.match(uri)
    return parts is not None and "@" in parts.group(2)


def _normalized_authority(scheme: str, authority: str) -> str | None:
    host_port = authority[authority.rfind("@") + 1 :]
    separator = _port_separator(host_port)
    host, port = (
        (host_port, "") if separator < 0 else (host_port[:separator], host_port[separator + 1 :])
    )
    if not host or "%" in host or not host.isascii():
        return None
    host = host.lower()
    if port in ("", _DEFAULT_PORTS.get(scheme, _DEFAULT_PORT)):
        return host
    return f"{host}:{port}"


def _port_separator(host_port: str) -> int:
    if not host_port.startswith("["):
        return host_port.rfind(":")
    search_from = max(host_port.find("]"), 0)
    return host_port.find(":", search_from)


def _normalized_path(raw: str) -> str | None:
    try:
        escaped = _normalized_escapes(raw.encode("utf-8"))
    except UnicodeEncodeError:
        return None
    if escaped is None:
        return None
    return _remove_dot_segments(escaped) or "/"


def _normalized_escapes(path: bytes) -> str | None:
    normalized: list[str] = []
    index = 0
    while index < len(path):
        byte = path[index]
        if byte != _PERCENT:
            normalized.append(_path_byte(byte, was_escaped=False))
            index += 1
            continue
        digits = path[index + 1 : index + _ESCAPE_LENGTH]
        if len(digits) < _ESCAPE_LENGTH - 1 or not all(digit in _HEX_DIGITS for digit in digits):
            return None
        normalized.append(_path_byte(int(digits, 16), was_escaped=True))
        index += _ESCAPE_LENGTH
    return "".join(normalized)


def _path_byte(byte: int, *, was_escaped: bool) -> str:
    if byte in _UNRESERVED or (not was_escaped and byte in _PATH_PUNCTUATION):
        return chr(byte)
    return f"%{byte:02X}"


def _remove_dot_segments(path: str) -> str:
    if path == "":
        return ""
    segments = path.split("/")[1:]
    resolved: list[str] = []
    for position, segment in enumerate(segments):
        is_last = position == len(segments) - 1
        if segment not in (".", ".."):
            resolved.append(segment)
            continue
        if segment == ".." and resolved:
            resolved.pop()
        if is_last:
            resolved.append("")
    return "/" + "/".join(resolved)
