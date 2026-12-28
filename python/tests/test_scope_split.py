"""Scope splitting on the white space of rule D8."""

from __future__ import annotations

from typing import Any

import pytest

from _claims import build, refused, user_payload
from isis_sdk._spaces import split_fields, trim_space


def test_scope_is_split_into_scopes() -> None:
    caller = build(user_payload(scope="read  write\tadmin:all"))
    assert caller.scopes == ("read", "write", "admin:all")
    assert caller.has_scope("write")
    assert not caller.has_scope("wri")


def test_budget_scopes_are_kept_verbatim() -> None:
    assert build(user_payload(scope="budget:5.00 read")).scopes == ("budget:5.00", "read")


@pytest.mark.parametrize("value", [None, ""])
def test_scope_absent_null_or_empty_is_no_scopes(value: Any) -> None:
    assert build(user_payload(scope=value)).scopes == ()
    assert build(user_payload()).scopes == ()


@pytest.mark.parametrize("value", [["read"], 5, {"a": 1}, True])
def test_scope_that_is_not_a_string_is_malformed(value: Any) -> None:
    with refused():
        build(user_payload(scope=value))


def test_scope_does_not_split_on_control_separators() -> None:
    assert build(user_payload(scope="a\x1cb c")).scopes == ("a\x1cb", "c")


GO_SPACE_CODES = (
    0x0B,
    0x0C,
    0x0D,
    0x0A,
    0x85,
    0xA0,
    0x1680,
    0x2003,
    0x200A,
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)
NON_SPACE_CODES = (0x200B, 0xFEFF, 0x1F, 0x180E)


@pytest.mark.parametrize("code", GO_SPACE_CODES)
def test_scope_splits_on_every_go_space(code: int) -> None:
    assert split_fields(f"a{chr(code)}b") == ("a", "b")


@pytest.mark.parametrize("code", NON_SPACE_CODES)
def test_scope_does_not_split_on_non_spaces(code: int) -> None:
    text = f"a{chr(code)}b"
    assert split_fields(text) == (text,)


def test_trim_space_uses_the_same_set() -> None:
    assert trim_space("　 token\xa0\n") == "token"
    assert trim_space("\x1ctoken\x1f") == "\x1ctoken\x1f"
