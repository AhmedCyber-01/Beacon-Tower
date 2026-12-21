import asyncio
import gzip

import httpx
import pytest

from backend.errors import (
    AccessRestrictedError,
    AuthenticationError,
    BlockedURLError,
    MalformedResponseError,
    PermanentHTTPError,
    RateLimitedError,
    ResponseTooLargeError,
    TemporaryError,
    UnsafeContentError,
)
from backend.security.http_client import SafeHttpClient
from backend.security.url_guard import UrlPolicy
from backend.tests.helpers import Router, public_resolver

POLICY = UrlPolicy(frozenset({"feeds.example.org", "pages.example.org"}))
URL = "https://feeds.example.org/data"


def fetch(settings, router, url=URL, **kwargs):
    client = SafeHttpClient(
        settings, POLICY, transport=router.transport, resolver=public_resolver
    )
    return asyncio.run(client.get(url, **kwargs)), client


@pytest.mark.parametrize(
    "answer,error",
    [
        (dict(status=401), AuthenticationError),
        (dict(status=403), AccessRestrictedError),
        (dict(status=404), PermanentHTTPError),
        (dict(status=408), TemporaryError),
        (dict(status=500), TemporaryError),
        (dict(status=503), TemporaryError),
        (dict(status=429, headers={"retry-after": "120"}), RateLimitedError),
        (httpx.ConnectTimeout("t"), TemporaryError),
        (httpx.ConnectError("c"), TemporaryError),
        (dict(body=b"<html>x</html>", content_type="text/html"), MalformedResponseError),
        (dict(body=b"MZ\x90\x00binary"), UnsafeContentError),
        (dict(body=b"PK\x03\x04zip"), UnsafeContentError),
        (dict(body=b"{}\x00"), UnsafeContentError),
        (dict(content_type="application/octet-stream"), MalformedResponseError),
        (dict(headers={"content-encoding": "br"}), MalformedResponseError),
        (
            dict(status=403, body=b"<title>Just a moment...</title>", content_type="text/html"),
            AccessRestrictedError,
        ),
    ],
)
def test_response_classification(settings, answer, error):
    with pytest.raises(error):
        fetch(settings, Router({"data": answer}))


def test_retry_after_is_reported(settings):
    router = Router({"data": dict(status=429, headers={"retry-after": "120"})})
    with pytest.raises(RateLimitedError) as caught:
        fetch(settings, router)
    assert caught.value.retry_after == 120
    assert len(router.requests) == 1  # no hammering inside the client


def test_telegram_style_retry_after_in_body(settings):
    router = Router({"data": dict(status=429, body={"parameters": {"retry_after": 33}})})
    with pytest.raises(RateLimitedError) as caught:
        fetch(settings, router)
    assert caught.value.retry_after == 33


def test_captcha_page_on_200_is_not_parsed(settings):
    router = Router(
        {"data": dict(body=b"<p>Please complete the CAPTCHA</p>", content_type="text/html")}
    )
    with pytest.raises(AccessRestrictedError):
        fetch(settings, router, accept=("text/html",))


@pytest.mark.parametrize(
    "answer",
    [
        dict(body=b"x" * 2000),
        dict(body=gzip.compress(b"0" * 100_000), headers={"content-encoding": "gzip"}),
        dict(headers={"content-length": "999999"}),
    ],
)
def test_size_limits_including_compression_bombs(settings, answer):
    small = settings.model_copy(update={"max_response_bytes": 1000})
    with pytest.raises(ResponseTooLargeError):
        fetch(small, Router({"data": answer}))


def test_gzip_is_decoded(settings):
    router = Router(
        {"data": dict(body=gzip.compress(b'{"a":1}'), headers={"content-encoding": "gzip"})}
    )
    response, _ = fetch(settings, router)
    assert response.content == b'{"a":1}'


def test_redirect_to_unlisted_host_is_blocked(settings):
    router = Router(
        {"data": dict(status=302, headers={"location": "https://169.254.169.254/latest"})}
    )
    with pytest.raises(BlockedURLError):
        fetch(settings, router)
    assert len(router.requests) == 1


def test_secret_headers_are_dropped_across_origins(settings):
    router = Router(
        {
            "feeds.example.org": dict(
                status=302, headers={"location": "https://pages.example.org/final"}
            ),
            "pages.example.org": dict(body={}),
        }
    )
    fetch(settings, router, secret_headers={"Authorization": "synthetic"})
    assert router.requests[0].headers["authorization"] == "synthetic"
    assert "authorization" not in router.requests[1].headers


def test_redirect_loop_stops(settings):
    router = Router({"data": dict(status=302, headers={"location": URL})})
    with pytest.raises(BlockedURLError):
        fetch(settings, router)
    assert len(router.requests) == settings.max_redirects + 1


def test_dns_answer_pointing_inside_is_blocked(settings):
    async def internal(host, port):
        return ["10.0.0.8"]

    router = Router({"data": dict(body={})})
    client = SafeHttpClient(settings, POLICY, transport=router.transport, resolver=internal)
    with pytest.raises(BlockedURLError):
        asyncio.run(client.get(URL))
    assert router.requests == []


def test_exhausted_quota_stops_the_next_request(settings):
    router = Router(
        {"data": dict(body={}, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "60"})}
    )
    client = SafeHttpClient(settings, POLICY, transport=router.transport, resolver=public_resolver)

    async def twice():
        await client.get(URL)
        await client.get(URL)

    with pytest.raises(RateLimitedError):
        asyncio.run(twice())
    assert len(router.requests) == 1


def test_only_get_and_post(settings):
    client = SafeHttpClient(settings, POLICY, resolver=public_resolver)
    with pytest.raises(BlockedURLError):
        asyncio.run(client.request("DELETE", URL))
