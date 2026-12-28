"""Signing keys: immutable key snapshots and the cache state machine."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from isis_sdk._jwks import SigningKey
from isis_sdk._jws import ParsedJWS, signature_matches
from isis_sdk.errors import KeysUnavailableError, SignatureError

UNKNOWN_KID = "unknown_kid"
BAD_SIGNATURE = "bad_signature"


@dataclass(frozen=True, slots=True)
class KeySnapshot:
    """The key set as of one successful load; ``version`` increases with every load."""

    version: int
    keys: tuple[SigningKey, ...]

    def _candidates(self, key_id: str | None) -> tuple[SigningKey, ...]:
        if key_id is not None:
            return tuple(key for key in self.keys if key.key_id == key_id)
        return self.keys if len(self.keys) == 1 else ()

    def verify(self, parsed: ParsedJWS) -> bytes:
        """Verify ``parsed`` against this snapshot and return its payload bytes.

        Raises ``SignatureError`` with reason "unknown_kid" when no key is a candidate and
        "bad_signature" when no candidate verifies.
        """
        candidates = self._candidates(parsed.key_id)
        if not candidates:
            raise SignatureError(
                detail=f"no published key matches kid {parsed.key_id!r}", reason=UNKNOWN_KID
            )
        for key in candidates:
            if key.public_key is None or key.algorithm not in (None, parsed.algorithm):
                continue
            if signature_matches(key.public_key, parsed):
                return parsed.payload
        raise SignatureError(detail="no published key verifies the signature", reason=BAD_SIGNATURE)


@dataclass(frozen=True, slots=True)
class Demand:
    """What a caller wants from the key state.

    ``needs_load(now)`` says whether a download could serve it; ``answer(now)`` returns the
    snapshot to use once the state is as current as it will get, or raises the load error.
    """

    needs_load: Callable[[float], bool]
    answer: Callable[[float], KeySnapshot]


class KeyState:
    """Decides when held keys are fresh, usable or must be reloaded.

    Time is a monotonic reading in seconds, passed in by the caller, so the state machine is pure.
    The caller serialises access, and never holds its lock across a download.
    """

    def __init__(
        self, *, max_age: timedelta, refetch_interval: timedelta, expiry: timedelta
    ) -> None:
        self._max_age = max_age.total_seconds()
        self._refetch_interval = refetch_interval.total_seconds()
        self._expiry = expiry.total_seconds()
        self._snapshot: KeySnapshot | None = None
        self._fetched_at = 0.0
        self._attempted_at: float | None = None
        self._last_error: KeysUnavailableError | None = None

    def is_fresh(self, now: float) -> bool:
        """Report whether the held snapshot is younger than ``max_age``."""
        return self._snapshot is not None and now - self._fetched_at < self._max_age

    def may_attempt(self, now: float) -> bool:
        """Report whether a load may start: none was tried yet, or the last try is old enough."""
        return self._attempted_at is None or now - self._attempted_at >= self._refetch_interval

    def held(self, now: float) -> KeySnapshot:
        """Return the held snapshot, which may be stale but within ``expiry``.

        Raises ``KeysUnavailableError`` when none was ever loaded (with the last load error, when
        there is one) or the last load is older than ``expiry``.
        """
        if self._snapshot is None:
            raise self._last_error or KeysUnavailableError(detail="no key set has been fetched")
        age = now - self._fetched_at
        if age >= self._expiry:
            raise KeysUnavailableError(
                detail=f"the key set was last fetched {age:.0f}s ago, past its expiry"
                + (f"; last attempt: {self._last_error.detail}" if self._last_error else "")
            )
        return self._snapshot

    def demand_held(self) -> Demand:
        """The demand for usable keys: a download is needed once the held keys are stale."""
        return Demand(lambda now: not self.is_fresh(now), self.held)

    def demand_newer_than(self, observed_version: int) -> Demand:
        """The demand for keys newer than ``observed_version``, which verification failed with."""
        return Demand(
            lambda _: self.is_current(observed_version), lambda _: self.refetched(observed_version)
        )

    def is_current(self, observed_version: int) -> bool:
        """Report whether ``observed_version`` is still the held version, so a reload could help."""
        return self._current_version() == observed_version

    def refetched(self, observed_version: int) -> KeySnapshot:
        """Return the snapshot to retry verification with after a reload was or was not allowed.

        A newer version than ``observed_version`` is returned as is. Otherwise the held snapshot is
        returned, unless the last load failed, which raises its ``KeysUnavailableError``.
        """
        if self._snapshot is None:
            raise self._last_error or KeysUnavailableError(detail="no key set has been fetched")
        if self._snapshot.version == observed_version and self._last_error is not None:
            raise self._last_error
        return self._snapshot

    def record_success(self, keys: tuple[SigningKey, ...], now: float) -> KeySnapshot:
        """Store a successful load and return the new snapshot."""
        self._snapshot = KeySnapshot(version=self._current_version() + 1, keys=keys)
        self._fetched_at = now
        self._last_error = None
        return self._snapshot

    def begin_attempt(self, now: float) -> None:
        """Note that a download starts at ``now``; this is what rate-limits the next one."""
        self._attempted_at = now

    def record_failure(self, error: KeysUnavailableError) -> None:
        """Note that the last download failed with ``error``."""
        self._last_error = error

    def record_load(
        self, loaded: tuple[SigningKey, ...] | KeysUnavailableError, now: float
    ) -> None:
        """Record the result of a download that finished at ``now``, as a success or a failure."""
        if isinstance(loaded, KeysUnavailableError):
            self.record_failure(loaded)
        else:
            self.record_success(loaded, now)

    def _current_version(self) -> int:
        return self._snapshot.version if self._snapshot else 0
