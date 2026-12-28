"""Optional-gate verification of the shared anonymous vectors."""

from __future__ import annotations

from typing import Any

import pytest

from _flavors import Flavor
from _vectors import entry_ids, gate_at, parse_instant, read_document, read_vectors
from isis_sdk import IncomingRequest, InvalidTokenError, MalformedError
from isis_sdk._gatecore import IDENTITY_HEADERS

ANONYMOUS = read_document("anonymous.json")
CASES = ANONYMOUS["optional_cases"]
AUDIENCE = "https://immich.example.test:8443"
CLOCK_VECTOR = next(
    entry for entry in read_vectors("negative.json") if entry["name"] == "bad_signature"
)
CLOCK = parse_instant(CLOCK_VECTOR["verify"]["at"])


@pytest.mark.parametrize("case", CASES, ids=entry_ids(CASES))
def test_optional_gate_follows_the_anonymous_case(flavor: Flavor, case: dict[str, Any]) -> None:
    gate, _ = gate_at(flavor, CLOCK, AUDIENCE)
    request = IncomingRequest(case["method"], case["url"], case["headers"])

    if case["expect"] == "anonymous":
        assert flavor.verify_optional(gate, request) is None
        return
    assert case["expect"] == "reject", f"unknown expectation {case['expect']!r}"
    with pytest.raises(InvalidTokenError):
        flavor.verify_optional(gate, request)


@pytest.mark.parametrize("name", ANONYMOUS["identity_header_names"])
def test_each_identity_header_without_an_assertion_is_refused(flavor: Flavor, name: str) -> None:
    gate, _ = gate_at(flavor, CLOCK, AUDIENCE)
    url = AUDIENCE + "/library"

    for spelling in (name, name.replace("-", "_")):
        with pytest.raises(MalformedError):
            flavor.verify_optional(gate, IncomingRequest("GET", url, {spelling: "value"}))


def test_the_gate_knows_exactly_the_identity_headers_of_the_vector() -> None:
    names = set(ANONYMOUS["identity_header_names"])

    assert names, "anonymous.json lists no identity header names"
    assert set(IDENTITY_HEADERS) == names, (
        f"unknown to the gate: {sorted(names - set(IDENTITY_HEADERS))}, "
        f"not in the vector: {sorted(set(IDENTITY_HEADERS) - names)}"
    )
