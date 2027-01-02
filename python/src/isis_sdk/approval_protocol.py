"""Shared CIBA approval response limits, error types and retry rules."""

from __future__ import annotations

import math
import re
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Literal

MIN_LIFETIME_SECONDS = 1
LIFETIME_SECONDS = 300
POLL_SECONDS = 5
MAX_BINDING_BYTES = 2048
MAX_DISPLAY_CHARACTERS = 1000
TOKEN_PATH = "/oauth2/token"  # noqa: S105
TOKEN_PREFIX = "isis_approval_"  # noqa: S105
PASSKEY_ACR = "phr"
APPROVED_DECISION = "approved"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_OAUTH_ERROR = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CHALLENGE = re.compile(r'(?i)\bDPoP\s+.*?\berror="([a-z0-9_]+)"')


class ApprovalError(ValueError):
    """Base type for approval errors."""


class ApprovalConflict(ApprovalError):
    """An operation ID already identified a different effect."""


class ApprovalUnavailable(ApprovalError):
    """There is no approval available to this grant."""


class ApprovalInvalidState(ApprovalError):
    """An approval record or response was malformed."""


class ApprovalOwnerRequired(ApprovalError):
    """The verified caller has no original human approval evidence."""


class ApprovalActionNotEnabled(ApprovalError):
    """The resource has not registered the approval action."""


class ApprovalIssuerError(ApprovalError):
    """An issuer refusal with its HTTP status and OAuth error code."""

    def __init__(self, code: str, http_status: int) -> None:
        self.code = code if _OAUTH_ERROR.fullmatch(code) else "invalid_response"
        self.http_status = http_status
        super().__init__(f"isis approvals: issuer returned {self.code} ({http_status})")


def issuer_failure(code: str, http_status: int) -> ApprovalError:
    """Map protocol-specific conditions to their public error types."""
    if code == "approval_operation_conflict":
        return ApprovalConflict("isis approvals: operation conflict")
    if code == "approval_action_not_enabled":
        return ApprovalActionNotEnabled("isis approvals: action not enabled")
    if code == "owner_required":
        return ApprovalOwnerRequired("isis approvals: owner required")
    return ApprovalIssuerError(code, http_status)


def oauth_code(value: object, challenge: str) -> str:
    """Read an OAuth response code or DPoP challenge."""
    if isinstance(value, str) and _OAUTH_ERROR.fullmatch(value):
        return value
    match = _CHALLENGE.search(challenge)
    return match[1] if match else "invalid_response"


def retry_after_seconds(header: str, now: datetime) -> int:
    """Parse delay seconds or an HTTP date from Retry-After."""
    if header.isascii() and header.isdecimal():
        return min(int(header[:12]), 2**32 - 1)
    try:
        retry_at = parsedate_to_datetime(header)
        return max(0, math.ceil((retry_at - now).total_seconds()))
    except (TypeError, ValueError, OverflowError):
        return 0


def consume_disposition(code: str) -> Literal["refused", "expired", "unknown"]:
    """Determine the terminal disposition after an issuer refuses to consume."""
    if code in ("access_denied", "invalid_token", "invalid_grant"):
        return "refused"
    return "expired" if code == "expired_token" else "unknown"


def valid_display(value: str) -> bool:
    """Check verbatim display text for UTF-8 and length."""
    if not 0 < len(value) <= MAX_DISPLAY_CHARACTERS:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def canonical_uuid(value: str | None) -> bool:
    """Check that the identifier is a lowercase UUID in canonical form."""
    return value is not None and _UUID.fullmatch(value) is not None
