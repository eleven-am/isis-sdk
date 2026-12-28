"""Request targets and origins: normalisation and canonical forms."""

from __future__ import annotations


def normalized_target(target: str) -> str:
    """Return ``target`` in the canonical form used to compare ``htu`` with the request URL.

    Scheme and host are lower-cased, the default port is dropped, and the query and fragment are
    removed; the escaped path is kept as is. Returns "" when ``target`` cannot be normalised.
    """
    raise NotImplementedError


def request_path(target: str) -> str:
    """Return the escaped path of a request target, without query or fragment.

    The target is a path with an optional query, or an absolute URL whose scheme and authority are
    ignored. Returns "" when no path can be read.
    """
    raise NotImplementedError


def canonical_origin(origin: str) -> str:
    """Return the scheme and host of ``origin``, lower-cased, with the default port dropped.

    Returns "" when ``origin`` has no scheme or host.
    """
    raise NotImplementedError


def canonical_address_of(uri: str) -> str:
    """Return the canonical address of ``uri``: origin as `canonical_origin`, plus the escaped path.

    Returns "" when ``uri`` has no scheme or host.
    """
    raise NotImplementedError
