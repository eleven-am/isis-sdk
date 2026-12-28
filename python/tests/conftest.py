"""Shared fixtures: the specification directory and the sync and async API flavours."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from _flavors import AsyncFlavor, Flavor, SyncFlavor


@pytest.fixture(scope="session")
def spec_dir() -> Path:
    """The repository's ``spec`` directory, which holds the conformance vectors."""
    return Path(__file__).resolve().parents[2] / "spec"


@pytest.fixture(params=["sync", "async"])
def flavor(request: pytest.FixtureRequest) -> Iterator[Flavor]:
    """The API flavour under test; every test that takes it runs once per flavour."""
    chosen: Flavor = SyncFlavor() if request.param == "sync" else AsyncFlavor()
    yield chosen
    chosen.close()
