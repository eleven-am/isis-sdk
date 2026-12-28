"""Shared fixtures: the specification directory and the sync and async API flavours."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from _flavors import AsyncFlavor, Flavor, SyncFlavor
from _tokens import KeyServer, Timeline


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


@pytest.fixture
def timeline(monkeypatch: pytest.MonkeyPatch) -> Timeline:
    """A controllable clock that also replaces the key cache's monotonic time source."""
    controlled = Timeline()
    monkeypatch.setattr("isis_sdk._keys.monotonic_seconds", lambda: controlled.monotonic)
    return controlled


@pytest.fixture
def key_server() -> KeyServer:
    """An in-memory key server publishing the first test signer's key."""
    return KeyServer()
