"""Request-target normalisation, mirroring the Go ``target.go`` and ``address.go`` rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from isis_sdk._target import (
    canonical_address_of,
    canonical_origin,
    has_userinfo,
    normalized_target,
    request_path,
)

NORMALIZED = [
    ("https://photos.example.test/library", "https://photos.example.test/library"),
    ("HTTPS://Photos.Example.TEST:443/a/./b?x=1#frag", "https://photos.example.test/a/b"),
    ("http://h:80/x", "http://h/x"),
    ("http://h:8080/x", "http://h:8080/x"),
    ("https://h:80/x", "https://h:80/x"),
    ("https://h", "https://h/"),
    ("https://h?x=1", "https://h/"),
    ("https://u:p@h/x", "https://h/x"),
    ("https://[::1]:443/x", "https://[::1]/x"),
    ("https://[::1]:8443/x", "https://[::1]:8443/x"),
    ("https://[::1]/x", "https://[::1]/x"),
    ("https://h/a%7eb", "https://h/a~b"),
    ("https://h/a%2fb", "https://h/a%2Fb"),
    ("https://h/a%2Fb", "https://h/a%2Fb"),
    ("https://h/a%2Bb", "https://h/a%2Bb"),
    ("https://h/a+b!$&'()*,;=:@", "https://h/a+b!$&'()*,;=:@"),
    ("https://h/a b", "https://h/a%20b"),
    ("https://h/café", "https://h/caf%C3%A9"),
    ("https://h/caf%c3%a9", "https://h/caf%C3%A9"),
    ("https://h/a/b/..", "https://h/a/"),
    ("https://h/a/..", "https://h/"),
    ("https://h/../a", "https://h/a"),
    ("https://h/a/.", "https://h/a/"),
    ("https://h/a//b", "https://h/a//b"),
    ("https://h/library/", "https://h/library/"),
]

UNNORMALIZABLE = [
    "",
    "/library",
    "h/library",
    "https:///x",
    "https://h/a%zz",
    "https://h/a%4",
    "https://h/a%",
    "https://%41/x",
    "https://hé/x",
    "https://\N{KELVIN SIGN}/x",
]


@pytest.mark.parametrize(("raw", "want"), NORMALIZED)
def test_normalized_target_returns_canonical_form(raw: str, want: str) -> None:
    got = normalized_target(raw)

    assert got == want, f"normalized_target({raw!r}) = {got!r}, want {want!r}"


@pytest.mark.parametrize("raw", UNNORMALIZABLE)
def test_normalized_target_returns_empty_for_unusable_input(raw: str) -> None:
    got = normalized_target(raw)

    assert got == "", f"normalized_target({raw!r}) = {got!r}, want empty"


@pytest.mark.parametrize(
    ("target", "want"),
    [
        ("/library", "/library"),
        ("/library?x=1", "/library"),
        ("/library#frag", "/library"),
        ("/a%2Fb?x", "/a%2Fb"),
        ("https://h/p?q#f", "/p"),
        ("https://h", ""),
        ("*", "*"),
        ("", ""),
    ],
)
def test_request_path_drops_authority_query_and_fragment(target: str, want: str) -> None:
    got = request_path(target)

    assert got == want, f"request_path({target!r}) = {got!r}, want {want!r}"


@pytest.mark.parametrize(
    ("origin", "want"),
    [
        ("HTTPS://App.Example.com:443/", "https://app.example.com"),
        ("http://app.example.com:8080", "http://app.example.com:8080"),
        ("http://app.example.com:80", "http://app.example.com"),
        ("https://app.example.com/path", "https://app.example.com"),
        ("null", ""),
        ("app.example.com", ""),
        ("", ""),
    ],
)
def test_canonical_origin_keeps_scheme_and_host(origin: str, want: str) -> None:
    got = canonical_origin(origin)

    assert got == want, f"canonical_origin({origin!r}) = {got!r}, want {want!r}"


@pytest.mark.parametrize(
    ("uri", "want"),
    [
        ("https://App.example.com:443/app/", "https://app.example.com/app"),
        ("https://app.example.com", "https://app.example.com"),
        ("https://app.example.com/", "https://app.example.com"),
        ("https://app.example.com/a%2Fb?x=1", "https://app.example.com/a%2Fb"),
        ("/app", ""),
        ("", ""),
    ],
)
def test_canonical_address_of_adds_the_escaped_path(uri: str, want: str) -> None:
    got = canonical_address_of(uri)

    assert got == want, f"canonical_address_of({uri!r}) = {got!r}, want {want!r}"


@pytest.mark.parametrize(
    ("uri", "want"),
    [
        ("https://user@app.example.com", True),
        ("https://user:pw@app.example.com/x", True),
        ("https://app.example.com/x@y", False),
        ("https://app.example.com", False),
    ],
)
def test_has_userinfo_reads_only_the_authority(uri: str, want: bool) -> None:
    assert has_userinfo(uri) is want, f"has_userinfo({uri!r}) should be {want}"


def test_binding_vectors_normalise_to_the_claimed_url(spec_dir: Path) -> None:
    cases: list[dict[str, Any]] = json.loads(
        (spec_dir / "vectors" / "v1" / "assertion_binding.json").read_text()
    )
    assert cases, "assertion_binding.json has no cases"

    for case in cases:
        requested = canonical_origin(case["origin"]) + request_path(case["request_target"])
        got = normalized_target(requested)
        want = normalized_target(case["htu"])
        assert got, f"{case['request_target']!r} did not normalise"
        assert got == want, f"{case['request_target']!r}: got {got!r}, want {want!r}"
