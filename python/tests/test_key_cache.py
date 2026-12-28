"""Key loading, rotation, rate limiting and the outage grace period of an issuer."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest

from _flavors import AsyncFlavor, Flavor, SyncFlavor
from _tokens import (
    AUDIENCE,
    START,
    KeyServer,
    Timeline,
    build_issuer,
    compact,
    mint,
    signer,
    standard_claims,
    verify_raw,
)
from isis_sdk import (
    InvalidTokenError,
    KeysUnavailableError,
    status_for,
)
from isis_sdk._effects import run_async
from isis_sdk._verify import TYPE_ASSERTION, verify_token

KEY_1 = signer("key-1")
KEY_2 = signer("key-2")
START_SECONDS = int(START.timestamp())
HOUR_CLAIMS = standard_claims(exp=START_SECONDS + 3600)
FRESH = timedelta(minutes=5)
REFETCH = timedelta(seconds=30)
SECOND = timedelta(seconds=1)


def reason_of(flavor: Flavor, issuer: Any, raw: str, **kwargs: Any) -> str:
    with pytest.raises(InvalidTokenError) as caught:
        verify_raw(flavor, issuer, raw, **kwargs)
    return caught.value.reason


def valid_token() -> str:
    return mint(KEY_1, HOUR_CLAIMS)


def test_keys_are_not_fetched_until_first_needed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    build_issuer(flavor, key_server, timeline)
    assert key_server.jwks_fetches == 0


def test_ready_loads_the_keys_once(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    verify_raw(flavor, issuer, valid_token())
    verify_raw(flavor, issuer, valid_token())
    assert key_server.jwks_fetches == 1


def test_keys_are_reloaded_once_they_are_older_than_max_age(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    verify_raw(flavor, issuer, valid_token())
    timeline.advance(FRESH - SECOND)
    verify_raw(flavor, issuer, valid_token())
    assert key_server.jwks_fetches == 1
    timeline.advance(SECOND)
    verify_raw(flavor, issuer, valid_token())
    assert key_server.jwks_fetches == 2


def test_unknown_kid_reloads_the_keys_once_after_the_refetch_interval(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    assert reason_of(flavor, issuer, mint(KEY_2, HOUR_CLAIMS)) == "unknown_kid"
    assert key_server.jwks_fetches == 2


def test_unknown_kid_right_after_a_load_does_not_reload(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH - SECOND)
    assert reason_of(flavor, issuer, mint(KEY_2, HOUR_CLAIMS)) == "unknown_kid"
    assert key_server.jwks_fetches == 1


def test_repeated_unknown_kids_reload_at_most_once_per_interval(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    for _ in range(5):
        reason_of(flavor, issuer, mint(KEY_2, HOUR_CLAIMS))
    assert key_server.jwks_fetches == 2


def test_rotated_key_is_picked_up_by_one_reload(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.publish_only(KEY_2)
    timeline.advance(REFETCH)
    assert verify_raw(flavor, issuer, mint(KEY_2, HOUR_CLAIMS))["sub"] == "user-1"
    assert key_server.jwks_fetches == 2


def test_rotation_is_not_visible_until_the_refetch_interval_has_passed(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.publish_only(KEY_2)
    timeline.advance(REFETCH - SECOND)
    assert reason_of(flavor, issuer, mint(KEY_2, HOUR_CLAIMS)) == "unknown_kid"
    timeline.advance(SECOND)
    assert verify_raw(flavor, issuer, mint(KEY_2, HOUR_CLAIMS))["sub"] == "user-1"


def test_bad_signature_reloads_once_and_stays_bad_when_keys_are_unchanged(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    forged = KEY_2.sign(TYPE_ASSERTION, HOUR_CLAIMS, key_id="key-1")
    assert reason_of(flavor, issuer, forged) == "bad_signature"
    assert reason_of(flavor, issuer, forged) == "bad_signature"
    assert key_server.jwks_fetches == 2


def test_crit_header_is_a_bad_signature_after_one_reload(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    header = {"alg": "RS256", "typ": TYPE_ASSERTION, "kid": "key-1", "crit": ["exp"]}
    raw = compact(header, json.dumps(HOUR_CLAIMS).encode(), KEY_1)
    assert reason_of(flavor, issuer, raw) == "bad_signature"
    assert key_server.jwks_fetches == 2


def test_failed_reload_for_an_unknown_kid_means_keys_unavailable(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    key_server.fail_jwks(503)
    with pytest.raises(KeysUnavailableError) as caught:
        verify_raw(flavor, issuer, mint(KEY_2, HOUR_CLAIMS))
    assert status_for(caught.value) == 503


def test_stale_keys_keep_verifying_during_an_outage(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.go_offline()
    timeline.advance(timedelta(minutes=6))
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"
    assert key_server.jwks_fetches == 2


def test_keys_expire_ten_minutes_after_the_last_successful_load(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.fail_jwks(503)
    timeline.advance(timedelta(minutes=10) - SECOND)
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"
    timeline.advance(SECOND)
    with pytest.raises(KeysUnavailableError):
        verify_raw(flavor, issuer, valid_token())


def test_verification_resumes_when_the_issuer_recovers_after_expiry(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.fail_jwks(503)
    timeline.advance(timedelta(minutes=11))
    with pytest.raises(KeysUnavailableError):
        verify_raw(flavor, issuer, valid_token())
    key_server.restore_jwks()
    timeline.advance(REFETCH)
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"


def test_outage_retries_are_rate_limited(
    flavor: Flavor, key_server: KeyServer, timeline: Timeline
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    flavor.ready(issuer)
    key_server.fail_jwks(503)
    timeline.advance(FRESH)
    for _ in range(4):
        verify_raw(flavor, issuer, valid_token())
    assert key_server.jwks_fetches == 2


def failing_empty_set(server: KeyServer) -> None:
    server.jwks_body = b'{"keys":[]}'


def failing_not_json(server: KeyServer) -> None:
    server.jwks_body = b"<html>"


@pytest.mark.parametrize(
    "break_server",
    [
        lambda server: server.fail_jwks(503),
        lambda server: server.go_offline(),
        failing_empty_set,
        failing_not_json,
    ],
)
def test_keys_that_cannot_be_loaded_at_first_fail_closed_and_are_retried_later(
    flavor: Flavor,
    key_server: KeyServer,
    timeline: Timeline,
    break_server: Callable[[KeyServer], None],
) -> None:
    issuer = build_issuer(flavor, key_server, timeline)
    break_server(key_server)
    with pytest.raises(KeysUnavailableError):
        flavor.ready(issuer)
    with pytest.raises(KeysUnavailableError):
        verify_raw(flavor, issuer, valid_token())
    assert key_server.jwks_fetches == 1
    key_server.jwks_body = None
    key_server.restore_jwks()
    timeline.advance(REFETCH)
    assert verify_raw(flavor, issuer, valid_token())["sub"] == "user-1"


def attempt_unknown(issuer: Any, raw: str) -> Any:
    steps = verify_token(issuer._verification.context, raw, AUDIENCE, TYPE_ASSERTION)
    return run_async(steps, issuer._verification)


def test_concurrent_threads_with_an_unknown_kid_cause_one_reload(timeline: Timeline) -> None:
    server = KeyServer()
    flavor = SyncFlavor()
    issuer = build_issuer(flavor, server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    unknown = mint(KEY_2, HOUR_CLAIMS)
    with ThreadPoolExecutor(8) as pool:
        outcomes = list(pool.map(lambda _: reason_of(flavor, issuer, unknown), range(8)))
    assert (outcomes, server.jwks_fetches) == (["unknown_kid"] * 8, 2)


def test_concurrent_tasks_with_an_unknown_kid_cause_one_reload(timeline: Timeline) -> None:
    server = KeyServer()
    flavor = AsyncFlavor()
    issuer = build_issuer(flavor, server, timeline)
    flavor.ready(issuer)
    timeline.advance(REFETCH)
    unknown = mint(KEY_2, HOUR_CLAIMS)

    async def burst() -> list[str]:
        async def reason() -> str:
            with pytest.raises(InvalidTokenError) as caught:
                await attempt_unknown(issuer, unknown)
            return caught.value.reason

        return list(await asyncio.gather(*(reason() for _ in range(8))))

    outcomes = flavor.run(burst())
    flavor.close()
    assert (outcomes, server.jwks_fetches) == (["unknown_kid"] * 8, 2)
