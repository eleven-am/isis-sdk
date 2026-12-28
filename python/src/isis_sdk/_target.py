"""Request targets and origins: normalisation and canonical forms."""

from __future__ import annotations

import re

_TARGET_PARTS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)")
_ORIGIN_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*")
_UNRESERVED = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" + b"-._~")
_PATH_PUNCTUATION = frozenset(b"!$&'()*+,;=:@/")
_PATH_UNESCAPED = _UNRESERVED | frozenset(b"$&+,/:;=@")
_PATH_VALID_ENCODED = _PATH_UNESCAPED | frozenset(b"!'()*[]%")
_QUERY_OR_FRAGMENT = re.compile(r"[?#]")
_HTTP_DEFAULT_PORT = "80"
_OTHER_DEFAULT_PORT = "443"
_SPACE = 0x20
_DELETE = 0x7F
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_PERCENT = ord("%")
_ESCAPE_LENGTH = 3


def normalized_target(target: str) -> str:
    """Return ``target`` in the canonical form used to compare ``htu`` with the request URL.

    Scheme and host are lower-cased, the default port is dropped, and the query and fragment are
    removed; the escaped path is kept as is. Returns "" when ``target`` cannot be normalised.
    """
    parts = _TARGET_PARTS.match(target)
    if parts is None:
        return ""
    origin = _origin_of(parts)
    path = _normalized_path(parts.group(3))
    if not origin or path is None:
        return ""
    return origin + path


def request_path(target: str) -> str:
    """Return the escaped path of a request target, without query or fragment.

    The target is a path with an optional query, or an absolute URL whose scheme and authority are
    ignored. Returns "" when no path can be read.
    """
    path = _ORIGIN_PREFIX.sub("", target, count=1)
    cut = _QUERY_OR_FRAGMENT.search(path)
    return path[: cut.start()] if cut else path


def canonical_origin(origin: str) -> str:
    """Return the scheme and host of ``origin``, lower-cased, with the default port dropped.

    Returns "" when ``origin`` has no scheme or host.
    """
    parts = _TARGET_PARTS.match(origin.rstrip("/"))
    return "" if parts is None else _origin_of(parts)


def escaped_path(path: str) -> str:
    """Return ``path`` as Go's ``url.URL.EscapedPath`` writes the path of a parsed URL.

    A path that is already validly encoded is returned unchanged; otherwise it is decoded and
    encoded again, escaping everything outside the path alphabet. Raises ``ValueError`` for a
    malformed percent escape or a string that cannot be encoded as UTF-8.
    """
    raw = path.encode("utf-8")
    decoded = _decoded_bytes(raw)
    if all(byte in _PATH_VALID_ENCODED for byte in raw):
        return path
    return "".join(chr(byte) if byte in _PATH_UNESCAPED else f"%{byte:02X}" for byte, _ in decoded)


def canonical_address_of(uri: str) -> str:
    """Return the canonical address of ``uri``: origin as `canonical_origin`, plus the escaped path.

    Returns "" when ``uri`` has no scheme or host, contains a control character, or has a path
    with a malformed escape: the cases where Go's ``url.Parse`` fails.
    """
    trimmed = uri.rstrip("/")
    parts = _TARGET_PARTS.match(trimmed)
    if parts is None or any(ord(char) < _SPACE or ord(char) == _DELETE for char in trimmed):
        return ""
    origin = _origin_of(parts)
    try:
        return origin + escaped_path(parts.group(3)) if origin else ""
    except ValueError:
        return ""


def check_fragment(uri: str) -> None:
    """Check the fragment of ``uri`` as Go's ``url.Parse`` does; a URI without one passes.

    Raises ``ValueError`` for a malformed percent escape or a string that cannot be encoded.
    """
    _, separator, fragment = uri.partition("#")
    if separator:
        _decoded_bytes(fragment.encode("utf-8"))


def has_userinfo(uri: str) -> bool:
    """Return True when the authority of the absolute URL ``uri`` carries user information."""
    parts = _TARGET_PARTS.match(uri)
    return parts is not None and "@" in parts.group(2)


def _origin_of(parts: re.Match[str]) -> str:
    scheme = parts.group(1).lower()
    authority = _normalized_authority(scheme, parts.group(2))
    return "" if authority is None else f"{scheme}://{authority}"


def _default_port(scheme: str) -> str:
    return _HTTP_DEFAULT_PORT if scheme == "http" else _OTHER_DEFAULT_PORT


def _normalized_authority(scheme: str, authority: str) -> str | None:
    host_port = authority[authority.rfind("@") + 1 :]
    separator = _port_separator(host_port)
    host, port = (
        (host_port, "") if separator < 0 else (host_port[:separator], host_port[separator + 1 :])
    )
    if not host or "%" in host or not host.isascii():
        return None
    host = host.lower()
    if port in ("", _default_port(scheme)):
        return host
    return f"{host}:{port}"


def _port_separator(host_port: str) -> int:
    if not host_port.startswith("["):
        return host_port.rfind(":")
    search_from = max(host_port.find("]"), 0)
    return host_port.find(":", search_from)


def _normalized_path(raw: str) -> str | None:
    try:
        decoded = _decoded_bytes(raw.encode("utf-8"))
    except ValueError:
        return None
    escaped = "".join(_path_byte(byte, was_escaped=was_escaped) for byte, was_escaped in decoded)
    return _remove_dot_segments(escaped) or "/"


def _decoded_bytes(path: bytes) -> list[tuple[int, bool]]:
    """Return each byte of ``path`` with whether it came from a percent escape."""
    decoded: list[tuple[int, bool]] = []
    index = 0
    while index < len(path):
        if path[index] != _PERCENT:
            decoded.append((path[index], False))
            index += 1
            continue
        digits = path[index + 1 : index + _ESCAPE_LENGTH]
        if len(digits) < _ESCAPE_LENGTH - 1 or not all(digit in _HEX_DIGITS for digit in digits):
            raise ValueError("malformed percent escape in path")
        decoded.append((int(digits, 16), True))
        index += _ESCAPE_LENGTH
    return decoded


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
