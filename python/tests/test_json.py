"""Strict JSON reading: refused constants and Go-compatible lone surrogates."""

from __future__ import annotations

import pytest

from isis_sdk._json import loads_strict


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
