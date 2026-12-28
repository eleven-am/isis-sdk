"""Resource verification of the shared access-token vectors."""

from __future__ import annotations

from typing import Any

import pytest

from _flavors import Flavor
from _vectors import (
    entry_ids,
    expected_caller,
    parse_instant,
    payload_of,
    read_vectors,
    resource_at,
)
from isis_sdk import Credential, SenderConstrainedError

ACCESS_TOKENS = read_vectors("access_token_positive.json")


@pytest.mark.parametrize("entry", ACCESS_TOKENS, ids=entry_ids(ACCESS_TOKENS))
def test_access_token_decodes_to_the_expected_caller(flavor: Flavor, entry: dict[str, Any]) -> None:
    resource = resource_at(flavor, parse_instant(entry["verify"]["at"]), entry["verify"]["aud"])
    authorization = "Bearer " + entry["token"]

    if "cnf" in entry["expected_claims"]:
        with pytest.raises(SenderConstrainedError):
            flavor.verify_authorization(resource, authorization)
        return

    got = flavor.verify_authorization(resource, authorization)

    assert got == expected_caller(entry["expected_claims"], Credential.OAUTH)
    assert got.credential is Credential.OAUTH
    assert dict(got.claims) == payload_of(entry["token"])
