"""Resource URIs: which ones configure a resource and which are refused as Go's url.Parse does."""

from __future__ import annotations

import pytest

from _flavors import Flavor
from isis_sdk import ConfigurationError
from isis_sdk.testing import FakeIssuer


def configure(flavor: Flavor, uri: str) -> None:
    fake = FakeIssuer()
    flavor.resource(flavor.issuer(fake.metadata(), fake.options()), uri)


@pytest.mark.parametrize(
    "uri",
    [
        "/api",
        "https://host/%zz",
        "https://host/api#%zz",
        "https://host/api#frag%2",
        "https://host/#%",
        "https://h/p\x01",
        "https://h/p?\x01",
        "https://h\x01/p",
        "https://h/p\x7f",
    ],
)
def test_a_uri_go_cannot_parse_is_a_configuration_error(flavor: Flavor, uri: str) -> None:
    with pytest.raises(ConfigurationError):
        configure(flavor, uri)


def test_a_control_character_in_the_fragment_is_accepted_as_go_does(flavor: Flavor) -> None:
    configure(flavor, "https://h/p#\x01")
