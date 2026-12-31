"""The request and response profile for dedicated Streams read tickets."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from isis_sdk._target import canonical_origin
from isis_sdk.errors import ConfigurationError, IsisError
from isis_sdk.fetch import FetchResponse

RESPONSE_TYPE = "https://isis.maix.ovh/token-types/isis-stream-read"
NAMESPACE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
STREAM = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
PERSON = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
NIL_PERSON = "00000000-0000-0000-0000-000000000000"


def valid_stream_namespace(value: str) -> bool:
    """Check the complete canonical namespace without normalizing it."""
    return NAMESPACE.fullmatch(value) is not None


def valid_stream_id(value: str) -> bool:
    """Check one canonical namespace followed by a slash and one stream component."""
    namespace, _, component = value.partition("/")
    return valid_stream_namespace(namespace) and STREAM.fullmatch(component) is not None


@dataclass(frozen=True, slots=True)
class IssuedStreamTicket:
    """A read ticket and its deadline, kept separate from OAuth Bearer credentials."""

    value: str = field(repr=False)
    expires_at: datetime


def _is_https_origin(resource: str) -> bool:
    try:
        split = urlsplit(resource)
        return (
            split.scheme == "https"
            and bool(split.hostname)
            and canonical_origin(resource) == resource
        )
    except ValueError:
        return False


def stream_ticket_form(resource: str, stream_id: str, recipient: str) -> dict[str, str]:
    """Build the client-credentials form for one stream and recipient."""
    if (
        not _is_https_origin(resource)
        or not valid_stream_id(stream_id)
        or not PERSON.fullmatch(recipient)
        or recipient == NIL_PERSON
    ):
        raise ConfigurationError(
            detail="Streams needs an HTTPS origin, a stream ID and a person ID"
        )
    details = [{"type": "isis_stream_read", "stream_id": stream_id, "recipient": recipient}]
    return {
        "grant_type": "client_credentials",
        "resource": resource,
        "authorization_details": json.dumps(details, separators=(",", ":")),
    }


def issued_stream_ticket(
    response: FetchResponse, decoded: dict[str, object], now: datetime
) -> IssuedStreamTicket:
    """Validate the dedicated ticket profile and return its expiry."""
    if response.status != 200:
        reason = decoded.get("error")
        # Refuse to reflect issuer-controlled descriptions, which may contain a credential.
        raise IsisError(
            reason=reason
            if isinstance(reason, str) and reason.isidentifier()
            else "invalid_response"
        )
    value, seconds = decoded.get("access_token"), decoded.get("expires_in")
    if (
        not isinstance(value, str)
        or not value
        or decoded.get("token_type") != RESPONSE_TYPE
        or "refresh_token" in decoded
        or "id_token" in decoded
        or type(seconds) is not int
        or not 1 <= seconds <= 3600
    ):
        raise IsisError(reason="invalid_response", detail="the Streams ticket response is invalid")
    return IssuedStreamTicket(value=value, expires_at=now + timedelta(seconds=seconds))
