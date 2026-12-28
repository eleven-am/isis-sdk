"""Key downloads: readers never wait on one, one download at a time, cancellation is safe."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest

from _flavors import AsyncFlavor, SyncFlavor
from _tokens import (
    ISSUER,
    JWKS_URI,
    KeyServer,
    Timeline,
    build_issuer,
    mint,
    signer,
    verify_raw,
)
from isis_sdk import FetchResponse, InvalidTokenError

KEY_1 = signer("key-1")
KEY_2 = signer("key-2")
REFETCH = timedelta(seconds=30)
WAIT_SECONDS = 5
PEEK_SECONDS = 2
READERS = 8
FIRST_VERSION = 1


class GatedFetcher:
    """Serves ``server``; the next key download blocks until ``release`` is set."""

    def __init__(self, server: KeyServer) -> None:
        self._server = server
        self.started = threading.Event()
        self.release = threading.Event()
        self.gated = False

    def __call__(self, url: str) -> FetchResponse:
        if self.gated and url == JWKS_URI:
            self.started.set()
            assert self.release.wait(WAIT_SECONDS)
        return self._server(url)


@pytest.fixture
def sync_flavor() -> SyncFlavor:
    return SyncFlavor()


@pytest.fixture
def async_flavor() -> Iterator[AsyncFlavor]:
    flavor = AsyncFlavor()
    yield flavor
    flavor.close()


def aged_issuer(flavor: Any, timeline: Timeline) -> tuple[Any, KeyServer, GatedFetcher]:
    server = KeyServer()
    gate = GatedFetcher(server)
    issuer = build_issuer(flavor, server, timeline, fetcher=gate)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    gate.gated = True
    return issuer, server, gate


def test_held_does_not_wait_for_a_download_in_progress_sync(
    sync_flavor: SyncFlavor, timeline: Timeline
) -> None:
    flavor = sync_flavor
    issuer, _, gate = aged_issuer(flavor, timeline)
    refetching = threading.Thread(target=lambda: issuer._keys.refetch(FIRST_VERSION))
    refetching.start()
    assert gate.started.wait(WAIT_SECONDS)
    reader = threading.Thread(target=issuer._keys.held)
    reader.start()
    reader.join(PEEK_SECONDS)
    stuck = reader.is_alive()
    gate.release.set()
    refetching.join()
    reader.join()
    assert not stuck, "held() waited for the download"


def test_held_does_not_wait_for_a_download_in_progress_async(
    async_flavor: AsyncFlavor, timeline: Timeline
) -> None:
    flavor = async_flavor
    issuer, _, gate = aged_issuer(flavor, timeline)

    async def scenario() -> None:
        refetching = asyncio.create_task(issuer._keys.refetch(FIRST_VERSION))
        await asyncio.to_thread(gate.started.wait, WAIT_SECONDS)
        try:
            await asyncio.wait_for(issuer._keys.held(), PEEK_SECONDS)
        finally:
            gate.release.set()
            await refetching

    flavor.run(scenario())


def test_concurrent_threads_share_one_download_and_all_see_the_rotated_key(
    sync_flavor: SyncFlavor, timeline: Timeline
) -> None:
    flavor = sync_flavor
    issuer, server, gate = aged_issuer(flavor, timeline)
    server.publish_only(KEY_2)
    entered = threading.Condition()
    arrivals: list[int] = []
    real_refetch = issuer._keys.refetch

    def counting_refetch(version: int) -> Any:
        with entered:
            arrivals.append(version)
            entered.notify_all()
        return real_refetch(version)

    issuer._keys.refetch = counting_refetch
    token = mint(KEY_2)

    def verify(_: int) -> str:
        try:
            return str(verify_raw(flavor, issuer, token)["iss"])
        except InvalidTokenError as error:
            return error.reason

    def release_when_all_arrived() -> None:
        with entered:
            assert entered.wait_for(lambda: len(arrivals) == READERS, WAIT_SECONDS)
        gate.release.set()

    releaser = threading.Thread(target=release_when_all_arrived)
    releaser.start()
    with ThreadPoolExecutor(READERS) as pool:
        outcomes = list(pool.map(verify, range(READERS)))
    releaser.join()
    assert (outcomes, server.jwks_fetches) == ([ISSUER] * READERS, 2)


def test_a_cancelled_waiter_does_not_cancel_the_shared_download(
    async_flavor: AsyncFlavor, timeline: Timeline
) -> None:
    flavor = async_flavor
    issuer, server, gate = aged_issuer(flavor, timeline)

    async def scenario() -> int:
        first = asyncio.create_task(issuer._keys.refetch(FIRST_VERSION))
        await asyncio.to_thread(gate.started.wait, WAIT_SECONDS)
        second = asyncio.create_task(issuer._keys.refetch(FIRST_VERSION))
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        gate.release.set()
        version: int = (await second).version
        return version

    assert flavor.run(scenario()) == FIRST_VERSION + 1
    assert server.jwks_fetches == 2


def test_a_cancelled_download_still_counts_against_the_rate_limit(
    async_flavor: AsyncFlavor, timeline: Timeline
) -> None:
    flavor = async_flavor
    issuer, server, gate = aged_issuer(flavor, timeline)

    async def scenario() -> None:
        first = asyncio.create_task(issuer._keys.refetch(FIRST_VERSION))
        await asyncio.to_thread(gate.started.wait, WAIT_SECONDS)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        gate.release.set()
        await issuer._keys.refetch(FIRST_VERSION)

    flavor.run(scenario())
    assert server.jwks_fetches == 2
