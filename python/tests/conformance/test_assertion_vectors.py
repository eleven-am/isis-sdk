"""Gate verification of the shared assertion vectors: positive, caller and negative cases."""

from __future__ import annotations

from typing import Any

import pytest

from _flavors import Flavor
from _vectors import (
    entry_ids,
    expected_caller,
    gate_at,
    parse_instant,
    payload_of,
    read_vectors,
    with_token_times,
)
from isis_sdk import (
    AudienceError,
    Credential,
    DisallowedAlgorithmError,
    ExpiredError,
    IncomingRequest,
    InvalidTokenError,
    NoCredentialError,
    SignatureError,
    WrongTypeError,
)

POSITIVE = read_vectors("assertion_positive.json")
CALLERS = {entry["name"]: entry for entry in read_vectors("callers.json")}
NEGATIVE = read_vectors("negative.json")
REQUEST_PATH = "/library"

FAILURES: dict[str, type[InvalidTokenError]] = {
    "wrong_typ": WrongTypeError,
    "disallowed_alg": DisallowedAlgorithmError,
    "wrong_aud": AudienceError,
    "expired": ExpiredError,
    "unknown_kid": SignatureError,
    "bad_signature": SignatureError,
}


def request_with(token: str) -> IncomingRequest:
    """Return the request the assertion vectors are bound to, carrying ``token``."""
    return IncomingRequest("GET", REQUEST_PATH, {"x-isis-assertion": token})


@pytest.mark.parametrize("entry", POSITIVE, ids=entry_ids(POSITIVE))
def test_assertion_decodes_to_the_declared_caller(flavor: Flavor, entry: dict[str, Any]) -> None:
    declared = CALLERS[entry["name"]]
    assert declared["audience"] == entry["verify"]["aud"]
    gate, _ = gate_at(flavor, parse_instant(entry["verify"]["at"]), entry["verify"]["aud"])

    got = flavor.verify(gate, request_with(entry["token"]))

    want = with_token_times(
        expected_caller(declared["claims"], Credential.SESSION), entry["expected_claims"]
    )
    assert got == want, f"caller mismatch for {entry['name']}"
    assert dict(got.claims) == payload_of(entry["token"])


@pytest.mark.parametrize("name", sorted(CALLERS))
def test_forwarded_identity_headers_without_an_assertion_are_refused(
    flavor: Flavor, name: str
) -> None:
    declared = CALLERS[name]
    positive = next(entry for entry in POSITIVE if entry["name"] == name)
    gate, _ = gate_at(flavor, parse_instant(positive["verify"]["at"]), declared["audience"])
    request = IncomingRequest("GET", REQUEST_PATH, declared["headers"])

    with pytest.raises(NoCredentialError):
        flavor.verify(gate, request)
    with pytest.raises(InvalidTokenError) as refusal:
        flavor.verify_optional(gate, request)
    assert refusal.value.reason == "malformed"


@pytest.mark.parametrize("entry", NEGATIVE, ids=entry_ids(NEGATIVE))
def test_negative_vector_fails_with_its_named_reason(flavor: Flavor, entry: dict[str, Any]) -> None:
    gate, keys = gate_at(flavor, parse_instant(entry["verify"]["at"]), entry["verify"]["aud"])

    with pytest.raises(FAILURES[entry["failure"]]) as refusal:
        flavor.verify(gate, request_with(entry["token"]))

    assert isinstance(refusal.value, InvalidTokenError)
    if entry["failure"] in ("unknown_kid", "bad_signature"):
        assert refusal.value.reason == entry["failure"]
    if entry["failure"] == "unknown_kid":
        assert keys.jwks_fetches == 1, "an unknown key id refetched keys inside the rate limit"
