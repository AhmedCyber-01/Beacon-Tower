"""CISA integrations: Known Exploited Vulnerabilities (KEV) and CSAF advisories.

CISA's RSS advisory feed is handled by ``rss_collector.RssCollector``.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any
from urllib.parse import urljoin

from backend.collectors.base import BaseCollector, FetchResult
from backend.errors import (
    CollectionFault,
    MalformedResponseError,
    PermanentHTTPError,
    ResponseTooLargeError,
    UnsafeContentError,
)
from backend.processors.normalizer import RawItem, decode_text, json_bytes, load_json
from backend.security.http_client import JSON_TYPES, TEXT_TYPES

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CSAF_PATH_RE = re.compile(r"^\d{4}/[a-z0-9][a-z0-9._-]{0,100}\.json$")
KEV_CATALOG_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


class CisaKevCollector(BaseCollector):
    async def collect(self) -> FetchResult:
        headers = {}
        if self.source.cursor.get("etag"):
            headers["If-None-Match"] = self.source.cursor["etag"]
        if self.source.cursor.get("last_modified"):
            headers["If-Modified-Since"] = self.source.cursor["last_modified"]
        response = await self.client.get(self.source.base_url, headers=headers, accept=JSON_TYPES)
        if response.not_modified:
            return FetchResult(cursor=dict(self.source.cursor), not_modified=True)

        payload = load_json(response.content)
        entries = self.require_list(payload, "vulnerabilities")
        result = FetchResult()
        limit = self.settings.max_items_per_run
        if len(entries) > limit:
            raise MalformedResponseError(
                f"catalogue has {len(entries)} entries, above NW_MAX_ITEMS_PER_RUN={limit}"
            )
        for position, entry in enumerate(entries):
            cve = entry.get("cveID") if isinstance(entry, dict) else None
            if not isinstance(cve, str) or not CVE_RE.match(cve):
                self.bad_item(result, f"vulnerabilities[{position}]", "missing or invalid cveID")
                continue
            result.items.append(self._item(cve, entry))
        result.cursor = {
            "etag": response.headers.get("etag"),
            "last_modified": response.headers.get("last-modified"),
            "catalog_version": str(payload.get("catalogVersion", ""))[:40],
        }
        return result

    def _item(self, cve: str, entry: dict) -> RawItem:
        def value(name: str) -> str:
            return str(entry.get(name) or "").strip()

        ransomware = value("knownRansomwareCampaignUse")
        lines = [
            f"{cve} - {value('vulnerabilityName')}",
            f"Vendor/product: {value('vendorProject')} / {value('product')}",
            value("shortDescription"),
            f"Required action: {value('requiredAction')}",
            f"Date added to KEV: {value('dateAdded')}",
            f"Due date: {value('dueDate')}",
            f"Known ransomware campaign use: {ransomware or 'Unknown'}",
            f"CWE: {', '.join(map(str, entry.get('cwes') or []))}",
            f"Notes: {value('notes')}",
        ]
        tags = ["cisa-kev", "known-exploited", cve, value("vendorProject"), value("product")]
        if ransomware.lower() == "known":
            tags.append("ransomware")
        return RawItem(
            external_id=cve,
            raw=json_bytes(entry),
            content_type="json",
            source_url=f"{KEV_CATALOG_PAGE}?search_api_fulltext={cve}",
            title=f"{cve}: {value('vulnerabilityName')}",
            description=value("shortDescription"),
            content="\n".join(lines),
            published_at=value("dateAdded"),
            tags=tags,
            partial=not value("shortDescription"),
        )


def _walk_vendors(branches: Any, found: list[str], depth: int = 0) -> None:
    if depth > 10 or not isinstance(branches, list):
        return
    for branch in branches:
        if not isinstance(branch, dict):
            continue
        if branch.get("category") == "vendor" and isinstance(branch.get("name"), str):
            found.append(branch["name"])
        _walk_vendors(branch.get("branches"), found, depth + 1)


class CsafAdvisoryCollector(BaseCollector):
    """``base_url`` points at a CSAF ``changes.csv`` index (path, last-changed)."""

    async def collect(self) -> FetchResult:
        index = await self.client.get(self.source.base_url, accept=TEXT_TYPES)
        rows: list[tuple[str, str]] = []
        result = FetchResult(cursor=dict(self.source.cursor))
        for row in csv.reader(io.StringIO(decode_text(index.content)[0])):
            if len(row) >= 2 and CSAF_PATH_RE.match(row[0]):
                rows.append((row[1], row[0]))  # (timestamp, path)
        if not rows:
            raise MalformedResponseError("changes.csv contains no advisory rows")
        rows.sort()

        last = (self.source.cursor.get("timestamp"), self.source.cursor.get("path"))
        if last[0]:
            pending = [r for r in rows if r > (last[0], last[1] or "")]
            batch = pending[: self.int_option("max_per_run", 25, maximum=200)]
        else:
            batch = rows[-self.int_option("initial_limit", 15, maximum=200) :]

        for timestamp, path in batch:
            url = urljoin(self.source.base_url, path)
            try:
                response = await self.client.get(url, accept=JSON_TYPES)
                result.items.append(self._item(url, path, response.content))
            except (
                PermanentHTTPError,
                MalformedResponseError,
                ResponseTooLargeError,
                UnsafeContentError,
            ) as exc:
                # This one document is broken; record it and carry on.
                self.bad_item(result, path, str(exc))
            except CollectionFault as exc:
                if not result.items and not result.item_faults:
                    raise
                result.interrupted = exc
                break
            result.cursor = {"timestamp": timestamp, "path": path}
        return result

    def _item(self, url: str, path: str, body: bytes) -> RawItem:
        payload = load_json(body)
        try:
            document = payload["document"]
            tracking = document["tracking"]
            advisory_id = str(tracking["id"])
            title = str(document["title"])
        except (KeyError, TypeError) as exc:
            raise MalformedResponseError("not a CSAF document") from exc

        web_url = url
        for ref in document.get("references") or []:
            if isinstance(ref, dict) and "web version" in str(ref.get("summary", "")).lower():
                web_url = ref.get("url") or url
        notes = [
            f"{n.get('title', 'Note')}: {n.get('text', '')}"
            for n in document.get("notes") or []
            if isinstance(n, dict)
            and str(n.get("title", "")).lower() not in ("legal notice", "recommended practices")
        ]
        cves: list[str] = []
        details: list[str] = []
        for vuln in payload.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve = str(vuln.get("cve") or "")
            if cve:
                cves.append(cve)
            for note in vuln.get("notes") or []:
                if isinstance(note, dict):
                    details.append(f"{cve}: {note.get('text', '')}")
            for fix in vuln.get("remediations") or []:
                if isinstance(fix, dict):
                    details.append(f"{cve} remediation: {fix.get('details', '')}")
        vendors: list[str] = []
        _walk_vendors((payload.get("product_tree") or {}).get("branches"), vendors)

        content = "\n\n".join(
            [
                f"{advisory_id}: {title}",
                f"CVEs: {', '.join(cves)}",
                *notes,
                *list(dict.fromkeys(details)),
            ]
        )
        return RawItem(
            external_id=advisory_id,
            raw=body,
            content_type="json",
            source_url=web_url,
            title=f"{advisory_id}: {title}",
            description=notes[0] if notes else title,
            content=content,
            published_at=tracking.get("current_release_date")
            or tracking.get("initial_release_date"),
            tags=["cisa-advisory", "csaf", advisory_id, *vendors[:10], *cves[:30]],
        )
