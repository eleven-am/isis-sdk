"""The request and response profile for dedicated Streams read tickets."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from isis_sdk._target import canonical_origin
from isis_sdk.application_origin import (
    OriginToken,
    origin_form,
    origin_token,
    origin_url,
    registered_origin,
)
from isis_sdk.errors import ConfigurationError, IsisError
from isis_sdk.fetch import FetchResponse, UrllibFetcher
from isis_sdk.service_auth import AsyncPostForm, PostForm, ServiceAuthentication, token_body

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


def _parameters(resource: str, stream_id: str, recipient: str) -> dict[str, str]:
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


def _nonce(response: FetchResponse, decoded: dict[str, object]) -> str:
    if decoded.get("error") != "use_dpop_nonce":
        return ""
    return next(
        (value for name, value in response.headers.items() if name.lower() == "dpop-nonce"), ""
    )


def _issued_ticket(
    response: FetchResponse, decoded: dict[str, object], now: datetime
) -> IssuedStreamTicket:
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


class ServiceClient:
    """A service role for requesting Streams read tickets with an existing service identity."""

    def __init__(
        self, auth: ServiceAuthentication, clock: Callable[[], datetime], post_form: PostForm | None
    ) -> None:
        self._auth = auth
        self._clock = clock
        self._fetch = UrllibFetcher()
        self._origin_token: OriginToken | None = None
        self._post = post_form or self._fetch.post_form

    def is_registered_application_origin(self, origin: str) -> bool:
        """Check an exact public application origin using the service's dedicated grant."""
        token = self._origin_token
        if token is None or token.renew_at <= self._clock():
            form = origin_form(self._auth.issuer)
            response = self._post(*self._auth.form_request(form))
            decoded = token_body(response)
            if self._auth.proves_key and (nonce := _nonce(response, decoded)):
                response = self._post(*self._auth.form_request(form, nonce))
                decoded = token_body(response)
            token = origin_token(response, decoded, self._auth, self._clock())
            self._origin_token = token
        url = origin_url(self._auth.issuer, origin)
        response = self._fetch.get(url, self._auth.resource_headers(url, token.value))
        return registered_origin(response)

    def stream_ticket(self, resource: str, stream_id: str, recipient: str) -> IssuedStreamTicket:
        """Request one read ticket for a canonical stream and a stable person ID."""
        form = _parameters(resource, stream_id, recipient)
        response = self._post(*self._auth.form_request(form))
        decoded = token_body(response)
        if self._auth.proves_key and (nonce := _nonce(response, decoded)):
            response = self._post(*self._auth.form_request(form, nonce))
            decoded = token_body(response)
        return _issued_ticket(response, decoded, self._clock())


class AsyncServiceClient:
    """The asyncio counterpart of the Streams ticket service client."""

    def __init__(
        self,
        auth: ServiceAuthentication,
        clock: Callable[[], datetime],
        post_form: AsyncPostForm | None,
    ) -> None:
        self._auth = auth
        self._clock = clock
        self._fetch = UrllibFetcher()
        self._origin_token: OriginToken | None = None
        self._post = post_form or self._fetch.post_form_async

    async def is_registered_application_origin(self, origin: str) -> bool:
        """Check an exact public application origin using the service's dedicated grant."""
        token = self._origin_token
        if token is None or token.renew_at <= self._clock():
            form = origin_form(self._auth.issuer)
            response = await self._post(*self._auth.form_request(form))
            decoded = token_body(response)
            if self._auth.proves_key and (nonce := _nonce(response, decoded)):
                response = await self._post(*self._auth.form_request(form, nonce))
                decoded = token_body(response)
            token = origin_token(response, decoded, self._auth, self._clock())
            self._origin_token = token
        url = origin_url(self._auth.issuer, origin)
        response = await self._fetch.get_async(url, self._auth.resource_headers(url, token.value))
        return registered_origin(response)

    async def stream_ticket(
        self, resource: str, stream_id: str, recipient: str
    ) -> IssuedStreamTicket:
        """Request one read ticket, closing the default transport socket on cancellation."""
        form = _parameters(resource, stream_id, recipient)
        response = await self._post(*self._auth.form_request(form))
        decoded = token_body(response)
        if self._auth.proves_key and (nonce := _nonce(response, decoded)):
            response = await self._post(*self._auth.form_request(form, nonce))
            decoded = token_body(response)
        return _issued_ticket(response, decoded, self._clock())
