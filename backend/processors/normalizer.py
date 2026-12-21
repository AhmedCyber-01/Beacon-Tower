"""Convert JSON, RSS/Atom, HTML and plain text into the common schema."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from backend.errors import MalformedResponseError
from backend.security.sanitizer import clean_text, html_title, html_to_text, safe_http_url
from backend.utils import parse_datetime

TITLE_MAX = 500
DESCRIPTION_MAX = 5_000
CONTENT_MAX = 200_000
MAX_TAGS = 50
CONTENT_TYPES = ("json", "rss", "html", "text")


@dataclass
class RawItem:
    """One item as received, plus the fields a collector pulled out of it."""

    external_id: str
    raw: bytes
    content_type: str
    source_url: str
    title: Any = ""
    description: Any = ""
    content: Any = ""
    published_at: Any = None
    tags: list = field(default_factory=list)
    is_html: bool = False  # description/content contain markup
    partial: bool = False  # collector could not extract everything


def decode_text(raw: bytes) -> tuple[str, bool]:
    """Return text and whether any bytes had to be replaced."""
    try:
        return raw.decode("utf-8-sig"), False
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), True


def load_json(raw: bytes) -> Any:
    try:
        return json.loads(decode_text(raw)[0])
    except (ValueError, RecursionError) as exc:
        raise MalformedResponseError(f"invalid JSON ({type(exc).__name__})") from exc


def json_bytes(value: Any) -> bytes:
    """Stable serialisation of one item from a JSON response (for raw storage)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def normalize_tags(tags: Any) -> list[str]:
    result: list[str] = []
    if not isinstance(tags, (list, tuple)):
        return result
    for tag in tags:
        if not isinstance(tag, (str, int)):
            continue
        cleaned = clean_text(tag, 100, single_line=True).lower()
        if cleaned and cleaned not in result:
            result.append(cleaned)
        if len(result) >= MAX_TAGS:
            break
    return result


def normalize_item(item: RawItem, fallback_url: str) -> dict[str, Any]:
    """Return the normalised fields (identity and hashes are added by the pipeline)."""
    convert = html_to_text if item.is_html else clean_text
    description_full = convert(str(item.description or ""))
    content_full = convert(str(item.content or ""))
    title_source = html_to_text(str(item.title or "")) if item.is_html else item.title
    title_full = clean_text(title_source, single_line=True)

    partial = item.partial
    if not content_full:  # many feeds only send a summary, or only a headline
        content_full, partial = description_full or title_full, True
    if not description_full:
        description_full = clean_text(content_full[:300], single_line=True)
        partial = True
    if not title_full:
        title_full = clean_text(description_full[:120], single_line=True)
        partial = True

    published = parse_datetime(item.published_at)
    url = safe_http_url(item.source_url)
    if url is None:
        url, partial = fallback_url, True

    truncated = (
        len(title_full) > TITLE_MAX
        or len(description_full) > DESCRIPTION_MAX
        or len(content_full) > CONTENT_MAX
    )
    if not content_full:
        status = "failed"
    elif truncated:
        status = "truncated"
    elif partial or published is None or decode_text(item.raw)[1]:
        status = "partial"
    else:
        status = "complete"

    return {
        "title": title_full[:TITLE_MAX],
        "description": description_full[:DESCRIPTION_MAX],
        "content": content_full[:CONTENT_MAX],
        "published_at": published,
        "source_url": url,
        "content_type": item.content_type,
        "tags": normalize_tags(item.tags),
        "extraction_status": status,
    }


# --------------------------------------------------------------------------- feeds
def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _children(node: ET.Element, *names: str) -> list[ET.Element]:
    return [child for child in node if _local(child.tag) in names]


def _text(node: ET.Element, *names: str) -> str:
    """First non-empty child text, trying names in priority order."""
    for name in names:
        for child in _children(node, name):
            value = "".join(child.itertext()).strip()
            if value:
                return value
    return ""


def parse_feed(raw: bytes, feed_url: str, max_items: int = 1000) -> list[RawItem]:
    """Parse RSS 2.0, RSS 1.0 (RDF) and Atom. DTDs and entities are rejected."""
    try:
        root = SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise MalformedResponseError("feed uses a DTD or XML entities; rejected") from exc
    except (ET.ParseError, ValueError, LookupError) as exc:
        raise MalformedResponseError(f"invalid XML feed ({type(exc).__name__})") from exc

    kind = _local(root.tag)
    if kind == "rss":
        channels = _children(root, "channel")
        entries = [item for channel in channels for item in _children(channel, "item")]
    elif kind == "rdf":
        channels, entries = _children(root, "channel"), _children(root, "item")
    elif kind == "feed":
        channels, entries = [root], _children(root, "entry")
    else:
        raise MalformedResponseError(f"not an RSS or Atom document (root element '{kind}')")
    if kind != "feed" and not channels:
        raise MalformedResponseError("RSS document has no channel")

    items: list[RawItem] = []
    for entry in entries[:max_items]:
        link = _text(entry, "link")
        if not link:  # Atom keeps the URL in an attribute
            links = _children(entry, "link")
            preferred = [x for x in links if x.get("rel", "alternate") == "alternate"]
            link = (preferred or links)[0].get("href", "") if links else ""
        title = _text(entry, "title")
        description = _text(entry, "description", "summary")
        content = _text(entry, "encoded", "content")
        published = _text(entry, "pubdate", "published", "date", "updated")
        identifier = _text(entry, "guid", "id") or link
        if not identifier:
            identifier = "sha256:" + hashlib.sha256(f"{title}|{published}".encode()).hexdigest()
        categories = [
            (c.get("term") or "".join(c.itertext())) for c in _children(entry, "category")
        ]
        items.append(
            RawItem(
                external_id=identifier,
                raw=ET.tostring(entry, encoding="utf-8"),
                content_type="rss",
                source_url=link or feed_url,
                title=title,
                description=description,
                content=content,
                published_at=published,
                tags=categories,
                is_html=True,
            )
        )
    return items


def parse_html_page(raw: bytes, url: str, tags: list[str] | None = None) -> RawItem:
    markup, _ = decode_text(raw)
    return RawItem(
        external_id=url,
        raw=raw,
        content_type="html",
        source_url=url,
        title=html_title(markup),
        content=html_to_text(markup),
        tags=tags or [],
    )


def parse_plain_text(raw: bytes, url: str, tags: list[str] | None = None) -> RawItem:
    text, _ = decode_text(raw)
    first_line = next((line for line in text.splitlines() if line.strip()), "")
    return RawItem(
        external_id=url,
        raw=raw,
        content_type="text",
        source_url=url,
        title=first_line,
        content=text,
        tags=tags or [],
    )
