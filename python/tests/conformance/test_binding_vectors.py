"""Gate verification of the shared binding vectors, with assertions minted by the fake issuer."""

from __future__ import annotations

from typing import Any

import pytest

from _flavors import Flavor
from _vectors import read_vectors
from isis_sdk import Caller, Credential, IncomingRequest, InvalidTokenError, Person, SubjectKind
from isis_sdk._target import canonical_origin
from isis_sdk.testing import FakeIssuer

BINDINGS = read_vectors("assertion_binding.json")
USER = Caller(
    subject="user-1",
    kind=SubjectKind.USER,
    credential=Credential.SESSION,
    person=Person(email="ada@example.test", email_verified=True),
)


def binding_id(entry: dict[str, Any]) -> str:
    """Name a binding vector by the request it describes."""
    return f"{entry['method']} {entry['origin']}{entry['request_target']}"


@pytest.mark.parametrize("entry", BINDINGS, ids=[binding_id(entry) for entry in BINDINGS])
def test_binding_vector_accepts_the_request_it_describes(
    flavor: Flavor, entry: dict[str, Any]
) -> None:
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), entry["origin"])
    assertion = fake.assertion_bound_to(
        canonical_origin(entry["origin"]), USER, entry["htm"], entry["htu"]
    )
    request = IncomingRequest(
        entry["method"], entry["request_target"], {"x-isis-assertion": assertion}
    )

    got = flavor.verify(gate, request)

    assert got.subject == USER.subject, f"wrong caller for {binding_id(entry)}"


def test_binding_method_is_case_sensitive(flavor: Flavor) -> None:
    origin = "https://photos.example.test"
    fake = FakeIssuer()
    gate = flavor.gate(flavor.issuer(fake.metadata(), fake.options()), origin)
    assertion = fake.assertion_bound_to(origin, USER, "GET", origin + "/library")
    request = IncomingRequest("get", "/library", {"x-isis-assertion": assertion})

    with pytest.raises(InvalidTokenError) as refusal:
        flavor.verify(gate, request)

    assert refusal.value.reason == "wrong_htm"
