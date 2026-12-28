"""The members every JWK must get right whatever its key type, checked as go-jose reads them."""

from __future__ import annotations

from typing import Any

from isis_sdk._json import JsonObject
from isis_sdk._jws import decode_member
from isis_sdk._target import check_url_parses
from isis_sdk.errors import MalformedError

TEXT_MEMBERS = ("use", "kty", "kid", "crv", "alg", "x5u", "x5t", "x5t#S256")
BINARY_MEMBERS = ("k", "x", "y", "n", "e", "pub", "priv", "d", "p", "q", "dp", "dq", "qi")
MEMBER_PRIVATE = "d"
MEMBER_CERTIFICATE_URL = "x5u"
PRIVATE_KEY_TYPES = ("RSA", "EC", "OKP")


def binary_member(member: dict[str, Any], name: str) -> bytes:
    """Return the bytes of the base64url member ``name`` of the JWK ``member``.

    Raises ``ValueError`` when it is absent, null, not a string or not base64url.
    """
    encoded = member.get(name)
    if not isinstance(encoded, str):
        raise ValueError(f"{name} is not a string")
    try:
        return decode_member(encoded)
    except MalformedError as exc:
        raise ValueError(f"{name} is not unpadded base64url") from exc


def check_members(member: JsonObject) -> None:
    """Check the members of the JWK ``member`` that go-jose refuses a whole key for.

    A member name repeated, a text member that is not a string, a binary member that is not
    base64url, an ``x5u`` that Go's ``url.Parse`` refuses, and a ``d`` member on an RSA, EC or OKP
    key (a private key has no place in a published set). A null member counts as absent. Raises
    ``ValueError``.
    """
    if member.duplicated:
        raise ValueError("a key repeats a member name")
    for name in TEXT_MEMBERS:
        if member.get(name) is not None and not isinstance(member[name], str):
            raise ValueError(f"{name} is not a string")
    for name in BINARY_MEMBERS:
        if member.get(name) is not None:
            binary_member(member, name)
    if member.get(MEMBER_PRIVATE) is not None and member.get("kty") in PRIVATE_KEY_TYPES:
        raise ValueError("a published key carries a private member")
    check_url_parses(member.get(MEMBER_CERTIFICATE_URL) or "")
