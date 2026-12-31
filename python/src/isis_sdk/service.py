"""Service clients that share the issuer's client-credentials authentication."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime
from threading import Lock

from isis_sdk.application_origin import (
    OriginToken,
    origin_form,
    origin_token,
    origin_url,
    registered_origin,
)
from isis_sdk.fetch import FetchResponse, UrllibFetcher
from isis_sdk.service_auth import AsyncPostForm, PostForm, ServiceAuthentication, token_body
from isis_sdk.streams import IssuedStreamTicket, issued_stream_ticket, stream_ticket_form


class _OriginTokenCache:
    def __init__(self, auth: ServiceAuthentication, clock: Callable[[], datetime]) -> None:
        self._auth = auth
        self._clock = clock
        self._token: OriginToken | None = None

    def current(self) -> OriginToken | None:
        token = self._token
        return token if token is not None and token.renew_at > self._clock() else None

    def renew(self, response: FetchResponse, body: dict[str, object]) -> OriginToken:
        token = origin_token(response, body, self._auth, self._clock())
        self._token = token
        return token


def _retry_nonce(
    auth: ServiceAuthentication, response: FetchResponse, decoded: dict[str, object]
) -> str:
    if not auth.proves_key or decoded.get("error") != "use_dpop_nonce":
        return ""
    return next(
        (value for name, value in response.headers.items() if name.lower() == "dpop-nonce"), ""
    )


class ServiceClient:
    """A service role for requesting tickets and looking up application origins."""

    def __init__(
        self, auth: ServiceAuthentication, clock: Callable[[], datetime], post_form: PostForm | None
    ) -> None:
        self._auth = auth
        self._clock = clock
        self._fetch = UrllibFetcher()
        self._origins = _OriginTokenCache(auth, clock)
        self._origin_lock = Lock()
        self._post = post_form or self._fetch.post_form

    def _request_token(self, form: dict[str, str]) -> tuple[FetchResponse, dict[str, object]]:
        response = self._post(*self._auth.form_request(form))
        decoded = token_body(response)
        if nonce := _retry_nonce(self._auth, response, decoded):
            response = self._post(*self._auth.form_request(form, nonce))
            decoded = token_body(response)
        return response, decoded

    def is_registered_application_origin(self, origin: str) -> bool:
        """Check an exact public application origin using the service's dedicated grant."""
        with self._origin_lock:
            token = self._origins.current()
            if token is None:
                token = self._origins.renew(*self._request_token(origin_form(self._auth.issuer)))
        url = origin_url(self._auth.issuer, origin)
        response = self._fetch.get(url, self._auth.resource_headers(url, token.value))
        return registered_origin(response)

    def stream_ticket(self, resource: str, stream_id: str, recipient: str) -> IssuedStreamTicket:
        """Request one read ticket for a canonical stream and a stable person ID."""
        response, decoded = self._request_token(stream_ticket_form(resource, stream_id, recipient))
        return issued_stream_ticket(response, decoded, self._clock())


class AsyncServiceClient:
    """The asyncio counterpart of the service client."""

    def __init__(
        self,
        auth: ServiceAuthentication,
        clock: Callable[[], datetime],
        post_form: AsyncPostForm | None,
    ) -> None:
        self._auth = auth
        self._clock = clock
        self._fetch = UrllibFetcher()
        self._origins = _OriginTokenCache(auth, clock)
        self._origin_lock = asyncio.Lock()
        self._post = post_form or self._fetch.post_form_async

    async def _request_token(self, form: dict[str, str]) -> tuple[FetchResponse, dict[str, object]]:
        response = await self._post(*self._auth.form_request(form))
        decoded = token_body(response)
        if nonce := _retry_nonce(self._auth, response, decoded):
            response = await self._post(*self._auth.form_request(form, nonce))
            decoded = token_body(response)
        return response, decoded

    async def is_registered_application_origin(self, origin: str) -> bool:
        """Check an exact public application origin using the service's dedicated grant."""
        async with self._origin_lock:
            token = self._origins.current()
            if token is None:
                response, decoded = await self._request_token(origin_form(self._auth.issuer))
                token = self._origins.renew(response, decoded)
        url = origin_url(self._auth.issuer, origin)
        response = await self._fetch.get_async(url, self._auth.resource_headers(url, token.value))
        return registered_origin(response)

    async def stream_ticket(
        self, resource: str, stream_id: str, recipient: str
    ) -> IssuedStreamTicket:
        """Request one read ticket, closing the default transport socket on cancellation."""
        response, decoded = await self._request_token(
            stream_ticket_form(resource, stream_id, recipient)
        )
        return issued_stream_ticket(response, decoded, self._clock())
