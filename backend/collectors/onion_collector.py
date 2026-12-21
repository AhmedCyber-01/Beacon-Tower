"""Worker-side onion collector.

It never opens a Tor connection itself. It asks the isolated *onion gateway*
(a separate container with no database, Redis or API credentials) to fetch an
allowlisted page, then treats the returned text as untrusted input.
"""

from __future__ import annotations

import httpx

from backend.collectors.base import BaseCollector, FetchResult
from backend.config import csv_set
from backend.errors import (
    AccessRestrictedError,
    BlockedURLError,
    CollectionFault,
    ConfigurationError,
    MalformedResponseError,
    PermanentHTTPError,
    RateLimitedError,
    ResponseTooLargeError,
    TemporaryError,
    UnsafeContentError,
)
from backend.processors.normalizer import parse_html_page, parse_plain_text
from backend.security.url_guard import validate_onion_url

_ERRORS = {
    cls.error_type: cls
    for cls in (
        AccessRestrictedError,
        BlockedURLError,
        MalformedResponseError,
        PermanentHTTPError,
        RateLimitedError,
        ResponseTooLargeError,
        TemporaryError,
        UnsafeContentError,
        ConfigurationError,
    )
}


class OnionCollector(BaseCollector):
    gateway_transport: httpx.AsyncBaseTransport | None = None  # replaced in tests

    async def collect(self) -> FetchResult:
        options = self.source.options
        if options.get("terms_reviewed") is not True or not options.get("authorization_ref"):
            raise ConfigurationError(
                "onion sources need options.terms_reviewed and options.authorization_ref"
            )
        token = self.settings.onion_gateway_token.get_secret_value()
        if not token:
            raise ConfigurationError("NW_ONION_GATEWAY_TOKEN is not set")
        urls = options.get("urls") or [self.source.base_url]
        result = FetchResult(cursor=dict(self.source.cursor))
        allowlist = csv_set(self.settings.onion_allowlist)

        for url in urls[: self.int_option("max_pages", 5, maximum=20)]:
            try:
                validate_onion_url(url, allowlist)
                await self.client.wait_for_slot()
                payload = await self._fetch(url, token)
                self.client.rate.requests += 1
                body = payload["text"].encode("utf-8")
                is_html = "html" in payload["content_type"]
                parser = parse_html_page if is_html else parse_plain_text
                result.items.append(parser(body, url, ["onion", *options.get("tags", [])]))
            except (
                PermanentHTTPError,
                MalformedResponseError,
                ResponseTooLargeError,
                UnsafeContentError,
            ) as exc:
                self.bad_item(result, url, str(exc))
            except CollectionFault as exc:
                if not result.items:
                    raise
                result.interrupted = exc
                break
        return result

    async def _fetch(self, url: str, token: str) -> dict:
        try:
            async with httpx.AsyncClient(
                transport=self.gateway_transport,
                timeout=self.settings.total_timeout + 30,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                response = await client.post(
                    f"{self.settings.onion_gateway_url.rstrip('/')}/fetch",
                    headers={"X-Gateway-Token": token},
                    json={"url": url},
                )
        except (httpx.HTTPError, OSError) as exc:
            raise TemporaryError(f"onion gateway unavailable ({type(exc).__name__})") from exc
        if response.status_code == 401:
            raise ConfigurationError("onion gateway rejected the shared token")
        try:
            payload = response.json()
        except ValueError as exc:
            raise TemporaryError(f"onion gateway HTTP {response.status_code}") from exc
        if response.status_code == 200 and isinstance(payload.get("text"), str):
            return payload
        error = _ERRORS.get(payload.get("error_type"), TemporaryError)
        raise error(
            str(payload.get("message", "onion fetch failed")),
            retry_after=payload.get("retry_after"),
        )
