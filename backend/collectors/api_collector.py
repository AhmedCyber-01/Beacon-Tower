"""Authenticated and public JSON APIs: URLhaus, AlienVault OTX, MISP,
Telegram Bot API and ransomware.live.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any
from urllib.parse import quote, urlsplit

from backend.collectors.base import BaseCollector, FetchResult
from backend.errors import (
    AuthenticationError,
    CollectionFault,
    ConfigurationError,
    MalformedResponseError,
    TemporaryError,
)
from backend.processors.normalizer import RawItem, json_bytes, load_json
from backend.security.sanitizer import defang, safe_http_url
from backend.utils import parse_datetime

MAX_INDICATORS = 200
_NETWORK_TYPES = (
    "url",
    "domain",
    "hostname",
    "ipv4",
    "ipv6",
    "ip-src",
    "ip-dst",
    "uri",
    "domain|ip",
    "ip-src|port",
    "ip-dst|port",
    "email",
)


def _show_indicator(kind: str, value: str) -> str:
    return defang(value) if kind.lower() in _NETWORK_TYPES else value


def _dicts(values: Any) -> list[dict]:
    return [v for v in values if isinstance(v, dict)] if isinstance(values, list) else []


class UrlhausCollector(BaseCollector):
    """Recent malicious URL reports. Indicators are defanged; none are visited."""

    async def collect(self) -> FetchResult:
        key = self.credential("cred_urlhaus_auth_key", "urlhaus_hosts")
        limit = self.int_option("limit", 500, maximum=1000)
        payload = await self.get_json(
            f"{self.source.base_url.rstrip('/')}/urls/recent/limit/{limit}/",
            secret_headers={"Auth-Key": key},
        )
        status = payload.get("query_status") if isinstance(payload, dict) else None
        if status == "no_results":
            return FetchResult()
        if isinstance(status, str) and "auth" in status.lower():
            raise AuthenticationError(f"URLhaus rejected the Auth-Key ({status})")
        if status != "ok":
            raise MalformedResponseError(f"unexpected URLhaus query_status: {status!r}")

        result = FetchResult()
        for position, entry in enumerate(self.require_list(payload, "urls")):
            if not isinstance(entry, dict) or not entry.get("id") or not entry.get("url"):
                self.bad_item(result, f"urls[{position}]", "entry has no id or url")
                continue
            shown = defang(str(entry["url"]))
            host = defang(str(entry.get("host") or urlsplit(str(entry["url"])[:2048]).netloc))
            threat = str(entry.get("threat") or "unknown")
            tags = entry.get("tags") if isinstance(entry.get("tags"), list) else []
            reference = safe_http_url(entry.get("urlhaus_reference"))
            result.items.append(
                RawItem(
                    external_id=str(entry["id"]),
                    raw=json_bytes(entry),
                    content_type="json",
                    source_url=reference or self.source.base_url,
                    title=f"URLhaus report {entry['id']}: {threat} on {host}",
                    description=f"{threat} URL reported to URLhaus: {shown}",
                    content="\n".join(
                        [
                            f"URL (defanged): {shown}",
                            f"Host: {host}",
                            f"Threat: {threat}",
                            f"Status at collection: {entry.get('url_status', 'unknown')}",
                            f"Reporter: {entry.get('reporter', 'unknown')}",
                            f"Tags: {', '.join(map(str, tags))}",
                        ]
                    ),
                    published_at=entry.get("date_added"),
                    tags=["urlhaus", "malicious-url", threat, *tags],
                )
            )
        return result


class _PagedCollector(BaseCollector):
    """Resumable pagination over "everything changed since X".

    The cursor keeps the page we reached. ``since`` only moves forward once every
    page of the window has been stored.
    """

    overlap = timedelta(minutes=5)

    async def paginate(self, default_days: int) -> FetchResult:
        cursor = self.source.cursor
        since = cursor.get("since") or int(
            (
                self.now()
                - timedelta(days=self.int_option("lookback_days", default_days, maximum=365))
            ).timestamp()
        )
        window_start = cursor.get("window_start") or int((self.now() - self.overlap).timestamp())
        page = int(cursor.get("page") or 1)
        result = FetchResult()
        for _ in range(self.int_option("max_pages", 10, maximum=100)):
            try:
                more = await self.fetch_page(int(since), page, result)
            except CollectionFault as exc:
                if not result.items:
                    raise
                result.interrupted = exc
                break
            if not more:
                result.cursor = {"since": window_start}
                return result
            page += 1
        result.cursor = {"since": since, "window_start": window_start, "page": page}
        return result

    async def fetch_page(self, since: int, page: int, result: FetchResult) -> bool:
        raise NotImplementedError


class OtxCollector(_PagedCollector):
    """AlienVault OTX: pulses the account subscribes to."""

    async def collect(self) -> FetchResult:
        self._key = self.credential("cred_otx_api_key", "otx_hosts")
        return await self.paginate(default_days=7)

    async def fetch_page(self, since: int, page: int, result: FetchResult) -> bool:
        modified_since = parse_datetime(since)
        payload = await self.get_json(
            f"{self.source.base_url.rstrip('/')}/pulses/subscribed",
            secret_headers={"X-OTX-API-KEY": self._key},
            params={
                "limit": self.int_option("page_size", 50, maximum=50),
                "page": page,
                "modified_since": modified_since.isoformat() if modified_since else None,
            },
        )
        for position, pulse in enumerate(self.require_list(payload, "results")):
            if not isinstance(pulse, dict) or not pulse.get("id") or not pulse.get("name"):
                self.bad_item(result, f"page {page} results[{position}]", "pulse has no id or name")
                continue
            indicators = _dicts(pulse.get("indicators"))
            lines = [
                f"{i.get('type', '?')}: "
                f"{_show_indicator(str(i.get('type', '')), str(i.get('indicator', '')))}"
                for i in indicators[:MAX_INDICATORS]
            ]
            if len(indicators) > MAX_INDICATORS:
                lines.append(f"... {len(indicators) - MAX_INDICATORS} more in the raw record")
            description = str(pulse.get("description") or "")
            tags = pulse.get("tags") if isinstance(pulse.get("tags"), list) else []
            result.items.append(
                RawItem(
                    external_id=str(pulse["id"]),
                    raw=json_bytes(pulse),
                    content_type="json",
                    source_url="https://otx.alienvault.com/pulse/"
                    + quote(str(pulse["id"]), safe=""),
                    title=pulse["name"],
                    description=description,
                    content="\n".join(
                        [
                            str(pulse["name"]),
                            description,
                            f"Author: {pulse.get('author_name', 'unknown')}",
                            *lines,
                        ]
                    ),
                    published_at=pulse.get("modified") or pulse.get("created"),
                    tags=["otx", *tags],
                )
            )
        return bool(payload.get("next"))


class MispCollector(_PagedCollector):
    """Published events from a MISP instance via the read-only restSearch endpoint."""

    async def collect(self) -> FetchResult:
        self._key = self.credential("cred_misp_api_key", "misp_hosts")
        return await self.paginate(default_days=7)

    async def fetch_page(self, since: int, page: int, result: FetchResult) -> bool:
        size = self.int_option("page_size", 25, maximum=100)
        response = await self.client.request(
            "POST",
            f"{self.source.base_url.rstrip('/')}/events/restSearch",
            headers={"Accept": "application/json"},
            secret_headers={"Authorization": self._key},
            json={
                "returnFormat": "json",
                "published": True,
                "timestamp": since,
                "limit": size,
                "page": page,
                "withAttachments": False,
            },
        )
        events = self.require_list(load_json(response.content), "response")
        excluded = {str(t).lower() for t in self.source.options.get("excluded_tags", ["tlp:red"])}
        for position, wrapper in enumerate(events):
            event = wrapper.get("Event") if isinstance(wrapper, dict) else None
            if not isinstance(event, dict) or not event.get("uuid") or not event.get("info"):
                self.bad_item(result, f"page {page} response[{position}]", "event has no uuid/info")
                continue
            attributes = _dicts(event.get("Attribute"))
            for obj in _dicts(event.get("Object")):
                attributes += _dicts(obj.get("Attribute"))
            tags = [str(t.get("name", "")) for t in _dicts(event.get("Tag"))]
            attribute_tags = [
                str(t.get("name", "")) for a in attributes for t in _dicts(a.get("Tag"))
            ]
            if excluded & {t.lower() for t in tags + attribute_tags}:
                continue  # restricted sharing marking: do not ingest at all
            # Never keep file payloads, even if the server sends them.
            for attribute in attributes:
                attribute.pop("data", None)
            lines = [
                f"{a.get('type', '?')}: "
                f"{_show_indicator(str(a.get('type', '')), str(a.get('value', '')))}"
                for a in attributes
                if a.get("type") not in ("attachment", "malware-sample")
            ][:MAX_INDICATORS]
            org = event.get("Orgc") if isinstance(event.get("Orgc"), dict) else {}
            result.items.append(
                RawItem(
                    external_id=str(event["uuid"]),
                    raw=json_bytes(event),
                    content_type="json",
                    source_url=f"{self.source.base_url.rstrip('/')}/events/view/"
                    f"{quote(str(event['uuid']), safe='')}",
                    title=event["info"],
                    description=f"MISP event from {org.get('name', 'unknown organisation')}",
                    content="\n".join([str(event["info"]), *lines]),
                    published_at=event.get("publish_timestamp") or event.get("date"),
                    tags=["misp", *tags],
                )
            )
        return len(events) >= size


class TelegramCollector(BaseCollector):
    """Telegram Bot API. A bot only sees channels whose owners added it, which is
    what makes this collection authorised. Media files are never downloaded.

    ``getUpdates`` confirms everything below ``offset``, so the offset is only
    advanced after messages are safely stored. Use one source per bot.
    """

    async def collect(self) -> FetchResult:
        token = self.credential("cred_telegram_bot_token", "telegram_hosts")
        allowed = {str(c).lstrip("@").lower() for c in self.source.options.get("allowed_chats", [])}
        if not allowed:
            raise ConfigurationError("options.allowed_chats must list the authorised channels")
        params: dict[str, Any] = {
            "limit": 100,
            "timeout": 0,
            "allowed_updates": '["channel_post","edited_channel_post"]',
        }
        if self.source.cursor.get("offset"):
            params["offset"] = self.source.cursor["offset"]
        payload = await self.get_json(
            f"{self.source.base_url.rstrip('/')}/bot{token}/getUpdates", params=params
        )
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            raise TemporaryError("Telegram API returned ok=false")

        result = FetchResult(cursor=dict(self.source.cursor))
        posts: dict[str, RawItem] = {}  # a later edit replaces the earlier post
        for update in self.require_list(payload, "result"):
            if not isinstance(update, dict) or not isinstance(update.get("update_id"), int):
                raise MalformedResponseError("update without update_id")
            result.cursor["offset"] = max(update["update_id"] + 1, result.cursor.get("offset") or 0)
            post = update.get("channel_post") or update.get("edited_channel_post")
            if not isinstance(post, dict) or not isinstance(post.get("chat"), dict):
                continue
            chat = post["chat"]
            username = str(chat.get("username") or "").lower()
            if str(chat.get("id")) not in allowed and username not in allowed:
                continue
            text = post.get("text") or post.get("caption")
            if not str(text or "").strip() or not isinstance(post.get("message_id"), int):
                continue  # media only
            external_id = f"{chat.get('id')}:{post['message_id']}"
            link = (
                f"https://t.me/{quote(username)}/{post['message_id']}"
                if username
                else f"{self.source.base_url.rstrip('/')}/chat/{quote(str(chat.get('id')))}"
            )
            posts[external_id] = RawItem(
                external_id=external_id,
                raw=json_bytes(post),
                content_type="text",
                source_url=link,
                title=str(text).strip().split("\n")[0][:200],
                content=str(text),
                description=str(text)[:500],
                published_at=post.get("date"),
                tags=["telegram", username or str(chat.get("id"))],
            )
        result.items = list(posts.values())
        return result


class RansomwareLiveCollector(BaseCollector):
    """Public ransomware victim listings as *unverified criminal claims*.

    Leak-site links are kept only inside the raw record and are never fetched.
    Read the provider's terms first: the free API is for personal use.
    """

    async def collect(self) -> FetchResult:
        if self.source.options.get("terms_reviewed") is not True:
            raise ConfigurationError("options.terms_reviewed must be true")
        payload = await self.get_json(self.source.base_url)
        if not isinstance(payload, list):
            raise MalformedResponseError("expected a JSON list of claims")
        result = FetchResult()
        for position, entry in enumerate(payload[: self.settings.max_items_per_run]):
            if not isinstance(entry, dict):
                self.bad_item(result, f"[{position}]", "entry is not an object")
                continue
            victim = str(entry.get("victim") or entry.get("post_title") or "").strip()
            group = str(entry.get("group") or entry.get("group_name") or "").strip()
            if not victim or not group:
                self.bad_item(result, f"[{position}]", "entry has no victim or group")
                continue
            when = entry.get("attackdate") or entry.get("published") or entry.get("discovered")
            identity = f"{group}|{victim}|{when}".lower()
            link = safe_http_url(entry.get("url"))
            if link and (urlsplit(link).hostname or "") not in (
                "www.ransomware.live",
                "ransomware.live",
            ):
                link = None
            description = (
                f"Unverified claim: the group '{group}' says it attacked '{victim}'. "
                "Listing by a criminal group is not proof of a breach."
            )
            result.items.append(
                RawItem(
                    external_id=hashlib.sha256(identity.encode()).hexdigest(),
                    raw=json_bytes(entry),
                    content_type="json",
                    source_url=link or self.source.base_url,
                    title=f"Unverified ransomware claim: {group} lists {victim}",
                    description=description,
                    content="\n".join(
                        [
                            description,
                            f"Claimed date: {when or 'unknown'}",
                            f"Country: {entry.get('country') or 'unknown'}",
                            f"Sector: {entry.get('activity') or 'unknown'}",
                        ]
                    ),
                    published_at=when,
                    tags=["ransomware", "unverified-claim", group],
                )
            )
        return result
