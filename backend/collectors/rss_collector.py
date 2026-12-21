"""Public RSS/Atom feeds and permitted public web pages."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from backend.collectors.base import BaseCollector, FetchResult
from backend.errors import (
    AccessRestrictedError,
    AuthenticationError,
    CollectionFault,
    ConfigurationError,
    MalformedResponseError,
    PermanentHTTPError,
    ResponseTooLargeError,
    UnsafeContentError,
)
from backend.processors.normalizer import decode_text, parse_feed, parse_html_page, parse_plain_text
from backend.security.http_client import FEED_TYPES, HTML_TYPES, TEXT_TYPES

ROBOTS_AGENT = "NightWatchAI-Collector"


class RssCollector(BaseCollector):
    async def collect(self) -> FetchResult:
        headers = {}
        if self.source.cursor.get("etag"):
            headers["If-None-Match"] = self.source.cursor["etag"]
        if self.source.cursor.get("last_modified"):
            headers["If-Modified-Since"] = self.source.cursor["last_modified"]
        response = await self.client.get(self.source.base_url, headers=headers, accept=FEED_TYPES)
        if response.not_modified:
            return FetchResult(cursor=dict(self.source.cursor), not_modified=True)
        items = parse_feed(
            response.content,
            self.source.base_url,
            self.int_option("max_items", 500, maximum=self.settings.max_items_per_run),
        )
        extra = list(self.source.options.get("tags") or [])
        for item in items:
            item.tags = [*extra, *item.tags]
        return FetchResult(
            items=items,
            cursor={
                "etag": response.headers.get("etag"),
                "last_modified": response.headers.get("last-modified"),
            },
        )


class WebPageCollector(BaseCollector):
    """Fetches an explicit list of public pages. It does not crawl or follow links.

    ``robots.txt`` is honoured, and the operator must record that the site's
    terms permit collection before the source can be saved.
    """

    async def collect(self) -> FetchResult:
        if self.source.options.get("terms_reviewed") is not True:
            raise ConfigurationError("options.terms_reviewed must be true")
        urls = self.source.options.get("urls") or [self.source.base_url]
        urls = urls[: self.int_option("max_pages", 10, maximum=50)]
        tags = list(self.source.options.get("tags") or [])
        result = FetchResult(cursor=dict(self.source.cursor))
        robots: dict[str, RobotFileParser] = {}

        for url in urls:
            try:
                parts = urlsplit(url)
                origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
                if origin not in robots:
                    robots[origin] = await self._robots(origin)
                if not robots[origin].can_fetch(ROBOTS_AGENT, url):
                    raise AccessRestrictedError("robots.txt disallows this page")
                response = await self.client.get(url, accept=HTML_TYPES + TEXT_TYPES)
                is_html = "html" in response.headers.get("content-type", "").lower()
                parser = parse_html_page if is_html else parse_plain_text
                result.items.append(parser(response.content, url, list(tags)))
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

    async def _robots(self, origin: str) -> RobotFileParser:
        parser = RobotFileParser()
        try:
            response = await self.client.get(
                f"{origin}/robots.txt", accept=("text/plain",), max_bytes=512 * 1024
            )
            lines = decode_text(response.content)[0].splitlines()
        except PermanentHTTPError:
            lines = []  # no robots.txt (404/410): nothing is disallowed
        except (AuthenticationError, AccessRestrictedError):
            lines = ["User-agent: *", "Disallow: /"]
        parser.parse(lines)
        delay = parser.crawl_delay(ROBOTS_AGENT)
        if delay:
            self.client.slow_down(float(delay))
        return parser
