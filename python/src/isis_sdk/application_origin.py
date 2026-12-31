"""Exact application origin checks for authenticated services."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlencode

from isis_sdk.errors import IsisError
from isis_sdk.fetch import FetchResponse
from isis_sdk.service_auth import ServiceAuthentication, token_body


@dataclass(frozen=True, slots=True)
class OriginToken:
    """A cached token for the lookup scope and its renewal deadline."""

    value: str = field(repr=False)
    renew_at: datetime


def origin_form(issuer: str) -> dict[str, str]:
    """Return the client-credentials form for the built-in resource."""
    return {
        "grant_type": "client_credentials",
        "resource": f"{issuer}/mcp",
        "scope": "isis.application_origins:read",
    }


def origin_url(issuer: str, origin: str) -> str:
    """Encode the lookup as one query parameter on the issuer."""
    return f"{issuer}/api/application-origin?{urlencode({'origin': origin})}"


def origin_token(
    response: FetchResponse, body: dict[str, object], auth: ServiceAuthentication, now: datetime
) -> OriginToken:
    """Validate the access token fields needed by the lookup transport."""
    expected = "DPoP" if auth.proves_key else "Bearer"
    value = body.get("access_token")
    expires = body.get("expires_in")
    if (
        response.status != 200
        or not isinstance(value, str)
        or not value
        or str(body.get("token_type")).casefold() != expected.casefold()
        or type(expires) is not int
        or not 0 < expires <= 86400
    ):
        raise IsisError(reason="invalid_response", detail="the origin token request failed")
    return OriginToken(value, now + timedelta(seconds=max(0, expires - 60)))


def registered_origin(response: FetchResponse) -> bool:
    """Read a successful boolean lookup or raise an error for any refusal."""
    if response.status != 200:
        raise IsisError(reason="origin_lookup_refused", detail=f"HTTP {response.status}")
    content_type = next(
        (value for name, value in response.headers.items() if name.lower() == "content-type"), ""
    )
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise IsisError(reason="invalid_response", detail="the origin lookup response is not JSON")
    body = token_body(response)
    registered = body.get("registered")
    if len(body) != 1 or not isinstance(registered, bool):
        raise IsisError(reason="invalid_response", detail="the origin lookup requires a boolean")
    return registered
