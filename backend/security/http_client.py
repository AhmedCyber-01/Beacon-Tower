"""The only way collectors talk to the internet.

Guarantees: allowlisted hosts, SSRF checks with the resolved IP pinned, manual
redirect validation, total deadline, bounded (decompressed) response size,
textual content only, and no attempt to get around 401/403/429/CAPTCHAs.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json as jsonlib
import ssl
import time
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx

from backend.config import Settings
from backend.errors import (
    AccessRestrictedError,
    AuthenticationError,
    BlockedURLError,
    CollectionFault,
    MalformedResponseError,
    PermanentHTTPError,
    RateLimitedError,
    ResponseTooLargeError,
    TemporaryError,
    UnsafeContentError,
)
from backend.security.sanitizer import redact
from backend.security.url_guard import (
    Resolver,
    UrlPolicy,
    ValidatedURL,
    resolve_and_check,
    system_resolver,
    validate_url,
)
from backend.utils import parse_datetime, utcnow

_BINARY_MAGIC = (
    b"MZ\x90\x00",
    b"\x7fELF",
    b"PK\x03\x04",
    b"%PDF-",
    b"\x1f\x8b",
    b"Rar!",
    b"7z\xbc\xaf",
    b"\xca\xfe\xba\xbe",
    b"\xcf\xfa\xed\xfe",
    b"\xd0\xcf\x11\xe0",
)
_CHALLENGE_MARKERS = (
    b"cf-browser-verification",
    b"cf_chl_opt",
    b"<title>just a moment...</title>",
    b"attention required! | cloudflare",
    b"captcha-delivery.com",
    b"please complete the captcha",
    b"verify you are a human",
)

JSON_TYPES = ("application/json", "text/json", "text/plain", "+json")
FEED_TYPES = (
    "application/rss+xml",
    "application/atom+xml",
    "application/rdf+xml",
    "application/xml",
    "text/xml",
    "+xml",
)
HTML_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
TEXT_TYPES = ("text/plain", "text/csv", "application/csv")


@dataclass
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    content: bytes
    url: str

    @property
    def not_modified(self) -> bool:
        return self.status == 304


@dataclass
class RateState:
    """What we learned about quota during one run; persisted on the source."""

    requests: int = 0
    limit: int | None = None
    remaining: int | None = None
    reset_at: datetime | None = None
    request_budget: int | None = None  # remaining daily quota set by the operator


def _int_or_none(value: str | None) -> int | None:
    try:
        number = int(float(value.split(",")[0].split(";")[0].strip()))  # type: ignore[union-attr]
    except (ValueError, AttributeError, OverflowError):
        return None
    return number if 0 <= number < 2**31 else None


def parse_retry_after(value: str | None, now: datetime | None = None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(min(int(value), 7 * 86400))
    when = parse_datetime(value)
    if when is None:
        return None
    return max(0.0, (when - (now or utcnow())).total_seconds())


def _reset_time(value: str | None) -> datetime | None:
    number = _int_or_none(value)
    if number is None:
        return None
    if number > 1_000_000_000:  # epoch seconds
        return parse_datetime(number)
    return utcnow() + timedelta(seconds=min(number, 7 * 86400))


def ensure_textual(content: bytes) -> None:
    if content.startswith(_BINARY_MAGIC) or b"\x00" in content[:65536]:
        raise UnsafeContentError("response looks like a binary or archive; discarded")


def detect_challenge(headers: Mapping[str, str], content: bytes) -> bool:
    if headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    head = content[:20000].lower()
    return any(marker in head for marker in _CHALLENGE_MARKERS)


async def read_limited_body(response: httpx.Response, max_bytes: int) -> bytes:
    """Stream the body, enforcing the limit on both wire and decompressed size."""
    declared = _int_or_none(response.headers.get("content-length"))
    if declared is not None and declared > max_bytes:
        raise ResponseTooLargeError(f"declared size {declared} exceeds {max_bytes} bytes")
    encoding = response.headers.get("content-encoding", "").strip().lower()
    if encoding in ("", "identity"):
        decompressor = None
    elif encoding in ("gzip", "x-gzip", "deflate"):
        decompressor = zlib.decompressobj(zlib.MAX_WBITS | 32)  # auto-detect gzip/zlib
    else:
        raise MalformedResponseError(f"unsupported content encoding '{encoding}'")

    body = bytearray()
    wire = 0
    async for chunk in response.aiter_raw():
        wire += len(chunk)
        if wire > max_bytes:
            raise ResponseTooLargeError(f"response exceeds {max_bytes} bytes")
        if decompressor is not None:
            try:
                chunk = decompressor.decompress(chunk, max_bytes - len(body) + 1)
            except zlib.error as exc:
                raise MalformedResponseError("corrupt compressed response") from exc
        body.extend(chunk)
        if len(body) > max_bytes or (decompressor is not None and decompressor.unconsumed_tail):
            raise ResponseTooLargeError(f"response exceeds {max_bytes} bytes")
    if decompressor is not None and wire and not decompressor.eof:
        raise TemporaryError("compressed response was truncated")
    return bytes(body)


class SafeHttpClient:
    def __init__(
        self,
        settings: Settings,
        policy: UrlPolicy,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver = system_resolver,
        coordinator: Any = None,
        rate_key: str = "default",
        min_interval: float = 0.0,
    ):
        self.settings = settings
        self.policy = policy
        self.rate = RateState()
        self._transport = transport
        self._resolver = resolver
        self._coordinator = coordinator
        self._rate_key = rate_key
        self._min_interval = min_interval

    def slow_down(self, seconds: float) -> None:
        """Raise the minimum request spacing (for example for robots Crawl-delay)."""
        self._min_interval = max(self._min_interval, seconds)

    async def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("GET", url, **kwargs)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        secret_headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        accept: tuple[str, ...] = JSON_TYPES,
        max_bytes: int | None = None,
        ok_statuses: tuple[int, ...] = (200,),
    ) -> HttpResponse:
        """``secret_headers`` are only ever sent to the originally requested origin."""
        if method not in ("GET", "POST"):
            raise BlockedURLError("only GET and read-only POST searches are permitted")
        if params:
            url = str(httpx.URL(url).copy_merge_params(dict(params)))
        origin: tuple[str, str, int] | None = None

        for _hop in range(self.settings.max_redirects + 1):
            target = validate_url(url, self.policy)
            current = (target.scheme, target.host, target.port)
            origin = origin or current
            send_headers = {
                "User-Agent": self.settings.user_agent,
                "Accept-Encoding": "gzip, deflate",
                **(headers or {}),
            }
            if secret_headers and current == origin:
                send_headers.update(secret_headers)

            await self.wait_for_slot()
            response = await self._send(method, target, send_headers, json, max_bytes)

            if response.status in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if not location:
                    raise MalformedResponseError("redirect without a Location header")
                if method != "GET":
                    raise BlockedURLError("redirects are not followed for POST requests")
                if "/bot" in httpx.URL(url).path:
                    raise BlockedURLError("redirects are not followed for token-bearing URLs")
                url = str(httpx.URL(url).join(location))
                continue
            return self._classify(response, accept, ok_statuses)
        raise BlockedURLError("too many redirects")

    async def wait_for_slot(self) -> None:
        rate = self.rate
        if rate.remaining == 0 and rate.reset_at and rate.reset_at > utcnow():
            raise RateLimitedError(
                "source rate limit is exhausted",
                retry_after=(rate.reset_at - utcnow()).total_seconds(),
            )
        if rate.request_budget is not None and rate.requests >= rate.request_budget:
            tomorrow = (utcnow() + timedelta(days=1)).replace(hour=0, minute=0, second=0)
            raise RateLimitedError(
                "daily request quota reached", retry_after=(tomorrow - utcnow()).total_seconds()
            )
        if self._coordinator is None or self._min_interval <= 0:
            return
        deadline = time.monotonic() + self.settings.max_inline_wait_seconds
        while True:
            wait = self._coordinator.reserve_slot(self._rate_key, self._min_interval)
            if wait <= 0:
                return
            if time.monotonic() + wait > deadline:
                raise RateLimitedError("local rate limit slot unavailable", retry_after=wait)
            await asyncio.sleep(wait)

    async def _send(
        self,
        method: str,
        target: ValidatedURL,
        headers: dict[str, str],
        json: Any,
        max_bytes: int | None,
    ) -> HttpResponse:
        limit = max_bytes or self.settings.max_response_bytes
        timeout = httpx.Timeout(self.settings.read_timeout, connect=self.settings.connect_timeout)
        try:
            async with asyncio.timeout(self.settings.total_timeout):
                request_url = httpx.URL(target.url)
                extensions: dict[str, Any] = {}
                proxy = self.settings.egress_proxy or None
                if proxy is None:
                    addresses = await resolve_and_check(target, self.policy, self._resolver)
                    if self._transport is None:
                        # Connect to the address we just checked (defeats DNS rebinding),
                        # while TLS still verifies the certificate against the host name.
                        headers["Host"] = request_url.netloc.decode("ascii")
                        request_url = request_url.copy_with(host=addresses[0])
                        extensions["sni_hostname"] = target.host
                else:
                    # The operator's egress proxy resolves names; we can only vet literals.
                    try:
                        ipaddress.ip_address(target.host)
                    except ValueError:
                        pass
                    else:
                        await resolve_and_check(target, self.policy, self._resolver)

                verify: Any = True
                if self.settings.ca_bundle:
                    verify = ssl.create_default_context(cafile=self.settings.ca_bundle)
                async with httpx.AsyncClient(
                    transport=self._transport,
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                    proxy=None if self._transport else proxy,
                    verify=verify,
                    limits=httpx.Limits(max_keepalive_connections=0),
                ) as client:
                    self.rate.requests += 1
                    request = client.build_request(
                        method, request_url, headers=headers, json=json, extensions=extensions
                    )
                    response = await client.send(request, stream=True)
                    try:
                        self._observe(response.headers)
                        if response.status_code in (301, 302, 303, 304, 307, 308):
                            body = b""
                        elif response.status_code >= 400:
                            try:
                                body = await read_limited_body(response, 65536)
                            except CollectionFault:
                                body = b""  # the status code is what matters
                        else:
                            body = await read_limited_body(response, limit)
                    finally:
                        await response.aclose()
                    return HttpResponse(
                        response.status_code,
                        dict(response.headers),
                        body,
                        redact(target.url, self.settings.secret_values()),
                    )
        except CollectionFault:
            raise
        except TimeoutError as exc:
            raise TemporaryError(f"request to '{target.host}' exceeded the total deadline") from exc
        except httpx.TimeoutException as exc:
            raise TemporaryError(f"timeout contacting '{target.host}'") from exc
        except (httpx.TransportError, OSError) as exc:
            detail = redact(f"{type(exc).__name__}: {exc}", self.settings.secret_values())
            raise TemporaryError(f"network error contacting '{target.host}' ({detail})") from exc

    def _observe(self, headers: Mapping[str, str]) -> None:
        def first(*names: str) -> str | None:
            return next((headers[n] for n in names if n in headers), None)

        limit = _int_or_none(first("x-ratelimit-limit", "ratelimit-limit"))
        remaining = _int_or_none(first("x-ratelimit-remaining", "ratelimit-remaining"))
        reset = _reset_time(first("x-ratelimit-reset", "ratelimit-reset"))
        if limit is not None:
            self.rate.limit = limit
        if remaining is not None:
            self.rate.remaining = remaining
        if reset is not None:
            self.rate.reset_at = reset

    def _classify(
        self, response: HttpResponse, accept: tuple[str, ...], ok_statuses: tuple[int, ...] = (200,)
    ) -> HttpResponse:
        status, headers = response.status, response.headers
        if status == 304:
            return response
        retry_after = parse_retry_after(headers.get("retry-after"))
        if retry_after is None and self.rate.reset_at and self.rate.remaining == 0:
            retry_after = max(0.0, (self.rate.reset_at - utcnow()).total_seconds())

        if status >= 400 and detect_challenge(headers, response.content):
            raise AccessRestrictedError(f"bot challenge or CAPTCHA (HTTP {status}); not bypassing")
        if status == 429:
            if retry_after is None:
                try:  # Telegram reports the delay in the body
                    retry_after = float(
                        jsonlib.loads(response.content)["parameters"]["retry_after"]
                    )
                except (ValueError, KeyError, TypeError, RecursionError):
                    retry_after = 60.0
            raise RateLimitedError("HTTP 429 from source", retry_after=retry_after)
        if status == 403 and self.rate.remaining == 0:
            raise RateLimitedError("HTTP 403 with exhausted quota", retry_after=retry_after or 3600)
        if status == 401:
            raise AuthenticationError("HTTP 401: credential missing or rejected")
        if status == 403:
            raise AccessRestrictedError("HTTP 403: access denied by source")
        if status in (408, 425) or status >= 500:
            raise TemporaryError(f"HTTP {status} from source", retry_after=retry_after)
        if status not in ok_statuses:
            raise PermanentHTTPError(f"unexpected HTTP status {status}", status=status)
        if status == 204 and not response.content:
            return response  # nothing to type-check, for example a Discord webhook

        if detect_challenge(headers, response.content) and "text/html" in headers.get(
            "content-type", ""
        ):
            raise AccessRestrictedError("bot challenge or CAPTCHA page returned; not bypassing")
        mime = headers.get("content-type", "").split(";")[0].strip().lower()
        if not mime or not any(
            mime.endswith(a) if a.startswith("+") else mime == a for a in accept
        ):
            raise MalformedResponseError(f"unexpected content type '{mime or 'missing'}'")
        ensure_textual(response.content)
        return response
