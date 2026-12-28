"""Strict JSON reading: refused constants and Go-compatible lone surrogates."""

from __future__ import annotations

import pytest

from isis_sdk._json import loads_first_value, loads_strict


def test_a_lone_surrogate_escape_becomes_the_replacement_character() -> None:
    assert loads_strict(b'{"sub":"a\\ud800b","\\udc00":"x"}') == {"sub": "a�b", "�": "x"}


def test_a_valid_surrogate_pair_is_kept() -> None:
    assert loads_strict(b'"\\ud83d\\ude00"') == "\U0001f600"


def test_an_escaped_backslash_before_u_is_not_a_surrogate_escape() -> None:
    assert loads_strict(b'"\\\\ud800"') == "\\ud800"


def test_a_high_surrogate_followed_by_a_non_low_escape_is_replaced_alone() -> None:
    assert loads_strict(b'"\\ud800\\u0041"') == "�A"


@pytest.mark.parametrize("constant", [b"NaN", b"Infinity", b"-Infinity"])
def test_non_finite_constants_are_refused(constant: bytes) -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        loads_strict(constant)


def test_the_first_value_is_read_and_what_follows_it_is_ignored() -> None:
    assert loads_first_value(b' {"a":1} trailing {') == {"a": 1}


def test_an_object_remembers_a_repeated_member_name_and_keeps_the_last_value() -> None:
    value = loads_first_value(b'{"a":1,"a":2}')
    assert (value, value.duplicated) == ({"a": 2}, True)


def test_an_object_without_a_repeated_member_name_is_not_marked() -> None:
    assert loads_first_value(b'{"a":1}').duplicated is False


@pytest.mark.parametrize("data", [b"", b"  ", b"{", b"[1,", b'{"a":NaN}'])
def test_a_document_without_a_complete_first_value_is_refused(data: bytes) -> None:
    with pytest.raises(ValueError, match=r"Expecting|not valid JSON"):
        loads_first_value(data)
