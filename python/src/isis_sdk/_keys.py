"""Signing keys: JWKS parsing, immutable key snapshots and the cache state machine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from isis_sdk._jws import ParsedJWS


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

    def verify(self, parsed: ParsedJWS) -> bytes:
        """Verify ``parsed`` against this snapshot and return its payload bytes.

        Raises ``SignatureError`` with reason "unknown_kid" when no key is a candidate and
        "bad_signature" when no candidate verifies.
        """
        raise NotImplementedError


def parse_jwks(body: bytes) -> tuple[SigningKey, ...]:
    """Parse a JWKS document into its signature keys.

    A key whose ``use`` is present and not "sig" is skipped. Raises ``KeysUnavailableError`` for
    bad JSON, an empty set, or any key that cannot be parsed.
    """
    raise NotImplementedError


class KeyState:
    """Decides when held keys are fresh, usable or must be reloaded.

    Time is a monotonic reading in seconds, passed in by the caller, so the state machine is pure.
    The caller serialises access.
    """

    def __init__(
        self, *, max_age: timedelta, refetch_interval: timedelta, expiry: timedelta
    ) -> None:
        self._max_age = max_age
        self._refetch_interval = refetch_interval
        self._expiry = expiry

    def is_fresh(self, now: float) -> bool:
        """Report whether the held snapshot is younger than ``max_age``."""
        raise NotImplementedError

    def held(self, now: float) -> KeySnapshot:
        """Return the held snapshot, which may be stale but within ``expiry``.

        Raises ``KeysUnavailableError`` when none was ever loaded or the last load is older than
        ``expiry``.
        """
        raise NotImplementedError

    def may_refetch(self, observed_version: int, now: float) -> bool:
        """Report whether a reload after a verification failure on ``observed_version`` is allowed.

        False when a newer version is already held, or the last attempt was less than
        ``refetch_interval`` ago.
        """
        raise NotImplementedError

    def record_success(self, keys: tuple[SigningKey, ...], now: float) -> KeySnapshot:
        """Store a successful load and return the new snapshot."""
        raise NotImplementedError

    def record_failure(self, now: float) -> None:
        """Note that a load attempt at ``now`` failed."""
        raise NotImplementedError
