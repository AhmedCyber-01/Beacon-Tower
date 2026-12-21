"""Isolated Tor fetcher. Run it in its own container:

    uvicorn backend.collectors.onion_gateway:create_app --factory --port 8100

It holds only an allowlist, a shared token and the Tor SOCKS address. It does
GET requests for text pages, follows no redirects and stores nothing.
"""
from __future__ import annotations

import asyncio
import secrets

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from backend.config import Settings, csv_set, get_settings
from backend.errors import (
    AccessRestrictedError,
    AuthenticationError,
    BlockedURLError,
    CollectionFault,
    MalformedResponseError,
    PermanentHTTPError,
    RateLimitedError,
    TemporaryError,
)
from backend.security.http_client import (
    detect_challenge,
    ensure_textual,
    parse_retry_after,
    read_limited_body,
)
from backend.security.url_guard import validate_onion_url

MAX_ONION_BYTES = 2 * 1024 * 1024


class FetchRequest(BaseModel):
    url: str = Field(max_length=2048)


async def fetch_onion(
    url: str, settings: Settings, transport: httpx.AsyncBaseTransport | None = None
) -> dict:
    validate_onion_url(url, csv_set(settings.onion_allowlist))
    if not settings.tor_socks_url.startswith("socks5h://"):
        raise BlockedURLError("NW_TOR_SOCKS_URL must use socks5h:// so names resolve inside Tor")
    try:
        async with asyncio.timeout(settings.total_timeout):
            async with httpx.AsyncClient(
                proxy=None if transport else settings.tor_socks_url,
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                timeout=settings.read_timeout,
            ) as client:
                headers = {"User-Agent": settings.user_agent, "Accept-Encoding": "gzip, deflate"}
                async with client.stream("GET", url, headers=headers) as response:
                    status = response.status_code
                    if status == 401:
                        raise AuthenticationError("page requires authentication")
                    if status == 403:
                        raise AccessRestrictedError("HTTP 403 from onion site")
                    if status == 429:
                        raise RateLimitedError(
                            "HTTP 429 from onion site",
                            retry_after=parse_retry_after(response.headers.get("retry-after"))
                            or 3600,
                        )
                    if status >= 500:
                        raise TemporaryError(f"HTTP {status} from onion site")
                    if status != 200:
                        raise PermanentHTTPError(f"HTTP {status} (redirects are not followed)")
                    content_type = response.headers.get("content-type", "").split(";")[0].lower()
                    if content_type not in ("text/html", "text/plain"):
                        raise MalformedResponseError(f"content type '{content_type}' not allowed")
                    body = await read_limited_body(response, MAX_ONION_BYTES)
    except CollectionFault:
        raise
    except (TimeoutError, httpx.HTTPError, OSError) as exc:
        raise TemporaryError(f"Tor fetch failed ({type(exc).__name__})") from exc
    ensure_textual(body)
    if detect_challenge({}, body):
        raise AccessRestrictedError("CAPTCHA or challenge page; not bypassing")
    return {"content_type": content_type, "text": body.decode("utf-8", errors="replace")}


def create_app(
    settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title="NIGHTWATCH onion gateway", docs_url=None, redoc_url=None,
                  openapi_url=None)
    limiter = asyncio.Semaphore(2)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/fetch")
    async def fetch(request: FetchRequest, x_gateway_token: str = Header(default="")):
        expected = settings.onion_gateway_token.get_secret_value()
        if not expected or not secrets.compare_digest(x_gateway_token.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="invalid token")
        try:
            async with limiter:
                return await fetch_onion(request.url, settings, transport)
        except CollectionFault as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error_type": exc.error_type,
                    "message": str(exc),
                    "retry_after": exc.retry_after,
                },
            )

    return app
