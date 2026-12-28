"""Signing keys: JWKS parsing, immutable key snapshots and the cache state machine."""

from __future__ import annotations

import base64
import binascii
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from isis_sdk._json import loads_strict
from isis_sdk._jws import ParsedJWS, signature_matches
from isis_sdk.errors import KeysUnavailableError, SignatureError
from isis_sdk.fetch import DEFAULT_MAX_BYTES, FetchResponse

HTTP_OK = 200
KEY_TYPE_RSA = "RSA"
USE_SIGNATURE = "sig"
UNKNOWN_KID = "unknown_kid"
BAD_SIGNATURE = "bad_signature"


def monotonic_seconds() -> float:
    """Return a monotonic clock reading in seconds; the one time source of the key cache."""
    return time.monotonic()


@dataclass(frozen=True, slots=True)
class SigningKey:
    """One usable key of a JWKS: its id, its optional ``alg`` and the RSA public key."""

    key_id: str | None
    algorithm: str | None
    public_key: RSAPublicKey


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
            raise SignatureError(UNKNOWN_KID, f"no published key matches kid {parsed.key_id!r}")
        for key in candidates:
            if key.algorithm not in (None, parsed.algorithm):
                continue
            if signature_matches(key.public_key, parsed):
                return parsed.payload
        raise SignatureError(BAD_SIGNATURE, "no published key verifies the signature")


def _decode_integer(encoded: Any) -> int:
    if not isinstance(encoded, str):
        raise ValueError("a key number is not a string")
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        return int.from_bytes(base64.urlsafe_b64decode(padded), "big")
    except binascii.Error as exc:
        raise ValueError("a key number is not base64url") from exc


def _optional_text(member: dict[str, Any], name: str) -> str | None:
    value = member.get(name)
    if value is None or isinstance(value, str):
        return value
    raise ValueError(f"{name} is not a string")


def _parse_key(member: Any) -> SigningKey | None:
    if not isinstance(member, dict):
        raise ValueError("a key is not a JSON object")
    if "use" in member and member["use"] != USE_SIGNATURE:
        return None
    if member.get("kty") != KEY_TYPE_RSA:
        return None
    numbers = RSAPublicNumbers(_decode_integer(member.get("e")), _decode_integer(member.get("n")))
    return SigningKey(
        key_id=_optional_text(member, "kid"),
        algorithm=_optional_text(member, "alg"),
        public_key=numbers.public_key(),
    )


def parse_jwks(body: bytes) -> tuple[SigningKey, ...]:
    """Parse a JWKS document into its signature keys.

    A key whose ``use`` is present and not "sig", or whose type is not RSA, is skipped. Raises
    ``KeysUnavailableError`` for bad JSON, an empty set, no usable key, or any RSA key that cannot
    be parsed.
    """
    try:
        document = loads_strict(body)
        members = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(members, list):
            raise ValueError("the key set has no keys member")
        parsed = [_parse_key(member) for member in members]
    except ValueError as exc:
        raise KeysUnavailableError(detail=f"key set unreadable: {exc}") from exc
    keys = tuple(key for key in parsed if key is not None)
    if not keys:
        raise KeysUnavailableError(detail="key set holds no usable signature key")
    return keys


class KeyState:
    """Decides when held keys are fresh, usable or must be reloaded.

    Time is a monotonic reading in seconds, passed in by the caller, so the state machine is pure.
    The caller serialises access.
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

    def may_refetch(self, observed_version: int, now: float) -> bool:
        """Report whether a reload after a verification failure on ``observed_version`` is allowed.

        False when a newer version is already held, or the last attempt was less than
        ``refetch_interval`` ago.
        """
        return self._current_version() == observed_version and self.may_attempt(now)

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
        self._attempted_at = now
        self._last_error = None
        return self._snapshot

    def record_failure(self, now: float, error: KeysUnavailableError) -> None:
        """Note that a load attempt at ``now`` failed with ``error``."""
        self._attempted_at = now
        self._last_error = error

    def record_response(self, outcome: FetchResponse | OSError, now: float) -> None:
        """Record the outcome of downloading the key set at ``now``, as a success or a failure."""
        try:
            self.record_success(_keys_from_outcome(outcome), now)
        except KeysUnavailableError as error:
            self.record_failure(now, error)

    def _current_version(self) -> int:
        return self._snapshot.version if self._snapshot else 0


def _keys_from_outcome(outcome: FetchResponse | OSError) -> tuple[SigningKey, ...]:
    if isinstance(outcome, OSError):
        raise KeysUnavailableError(detail=f"key set unreachable: {outcome}")
    if outcome.status != HTTP_OK:
        raise KeysUnavailableError(detail=f"key set endpoint answered {outcome.status}")
    if len(outcome.body) > DEFAULT_MAX_BYTES:
        raise KeysUnavailableError(detail="key set is larger than the size limit")
    return parse_jwks(outcome.body)
