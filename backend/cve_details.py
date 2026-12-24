"""Everything my public site shows about one CVE.

Three public sources, no keys: the official CVE record, CISA's list of exploited CVEs (KEV), and
EPSS, which estimates how likely a CVE is to be attacked in the next 30 days. The CVE record has
to answer. If one of the other two doesn't, the page says it couldn't check instead of guessing.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from backend.config import Settings
from backend.enrichment.providers import number, parse_json, text
from backend.errors import CollectionFault, MalformedResponseError, PermanentHTTPError
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import safe_http_url
from backend.security.url_guard import UrlPolicy

CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,9})", re.ASCII)
RECORDS = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
KEV_LIST = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
HOSTS = frozenset({"raw.githubusercontent.com", "api.first.org"})
EPSS_BATCH = 100
MAX_ROWS = 12
MAX_LINKS = 3
ANY_VERSION = frozenset({"", "0", "*", "n/a", "unspecified", "unknown"})


def make_client(settings: Settings, transport: Any = None, resolver: Any = None) -> SafeHttpClient:
    extra = {"resolver": resolver} if resolver else {}
    return SafeHttpClient(settings, UrlPolicy(allowed_hosts=HOSTS), transport=transport, **extra)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


async def epss_scores(client: SafeHttpClient, cves: list[str]) -> dict[str, dict[str, Any]]:
    """EPSS answers for up to 100 CVEs per request, so a whole list costs a few requests."""
    found: dict[str, dict[str, Any]] = {}
    for start in range(0, len(cves), EPSS_BATCH):
        batch = cves[start : start + EPSS_BATCH]
        answer = await client.get(EPSS, params={"cve": ",".join(batch), "limit": EPSS_BATCH})
        for row in _dicts(_dict(parse_json(answer.content)).get("data")):
            chance = number(row.get("epss"))
            if row.get("cve") in batch and chance is not None and 0 <= chance <= 1:
                found[row["cve"]] = {
                    "epss": chance,
                    "percentile": number(row.get("percentile")),
                    "score_date": text(row.get("date"), 20),
                }
    return found


def _severity(containers: list[dict[str, Any]]) -> dict[str, Any] | None:
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        for container in containers:
            for metric in _dicts(container.get("metrics")):
                score = number(_dict(metric.get(key)).get("baseScore"))
                if score is not None and 0 <= score <= 10:
                    label = text(metric[key].get("baseSeverity"), 20).lower()
                    return {"score": score, "label": label, "version": key[5:].replace("_", ".")}
    return None


def _affected(cna: dict[str, Any]) -> tuple[list[dict[str, str]], int]:
    """(product, affected versions, first fixed version) rows, and how many didn't fit."""
    rows: list[dict[str, str]] = []
    for item in _dicts(cna.get("affected")):
        product = text(item.get("product"), 90)
        if not product or product.lower() == "n/a":
            continue
        for version in _dicts(item.get("versions")):
            if version.get("status") != "affected" or version.get("versionType") == "git":
                continue
            start = text(version.get("version"), 60)
            below, last = text(version.get("lessThan"), 60), text(
                version.get("lessThanOrEqual"), 60
            )
            if "*" in below + last:  # an open end, so there is no single fixed version
                below, last = "", ""
                start = f"{start} and later" if start.lower() not in ANY_VERSION else "All versions"
            elif start.lower() in ANY_VERSION:
                start = "Older versions" if below else f"Up to {last}" if last else "Not given"
            elif last and last != start:
                start = f"{start} to {last}"
            row = {"product": product, "versions": start, "fixed": below}
            if row not in rows:
                rows.append(row)
    return rows[:MAX_ROWS], max(0, len(rows) - MAX_ROWS)


def _links(cve: str, cna: dict[str, Any], kev: dict[str, Any]) -> list[dict[str, str]]:
    """Vendor advisories only. Other references can lead to working exploits, so I skip them."""
    urls = [u.strip() for u in str(kev.get("notes") or "").split(";")]
    urls += [
        str(ref.get("url"))
        for ref in _dicts(cna.get("references"))
        if "vendor-advisory" in (ref.get("tags") or [])
    ]
    links: list[dict[str, str]] = []
    for raw in urls:
        url = safe_http_url(raw)
        host = url.split("/")[2].lower() if url else ""
        if not url or not url.startswith("https://") or host.endswith(("cisa.gov", "nist.gov")):
            continue
        if url not in [link["url"] for link in links] and len(links) < MAX_LINKS:
            links.append({"name": f"Advisory on {host.removeprefix('www.')}", "url": url})
    if kev:
        kev_page = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        links.append({"name": "CISA KEV", "url": f"{kev_page}?search_api_fulltext={cve}"})
    links.append({"name": "CVE record", "url": f"https://www.cve.org/CVERecord?id={cve}"})
    links.append({"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"})
    return links


def _kev_facts(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "listed": True,
        "added": text(entry.get("dateAdded"), 10),
        "due": text(entry.get("dueDate"), 10),
        "ransomware": text(entry.get("knownRansomwareCampaignUse"), 20).lower() == "known",
        "check_for_break_in": text(entry.get("forensicTriage"), 10).lower() == "yes",
        "stop_using": "discontinue use" in str(entry.get("requiredAction") or "").lower(),
    }


async def _kev_entry(client: SafeHttpClient, cve: str) -> dict[str, Any]:
    listed = _dicts(_dict(parse_json((await client.get(KEV_LIST)).content)).get("vulnerabilities"))
    if not listed:
        raise MalformedResponseError("the KEV list came back empty")
    return next((entry for entry in listed if entry.get("cveID") == cve), {})


async def _record(client: SafeHttpClient, cve: str) -> dict[str, Any] | None:
    _, year, serial = cve.split("-")
    try:
        answer = await client.get(f"{RECORDS}/{year}/{serial[:-3]}xxx/{cve}.json")
    except PermanentHTTPError as exc:
        if exc.status == 404:
            return None
        raise
    return _dict(parse_json(answer.content))


async def _gather(cve: str, client: SafeHttpClient) -> dict[str, Any] | None:
    record, kev, epss = await asyncio.gather(
        _record(client, cve),
        _kev_entry(client, cve),
        epss_scores(client, [cve]),
        return_exceptions=True,
    )
    if isinstance(record, BaseException):
        raise record
    if record is None:
        return None
    for other in (kev, epss):
        if isinstance(other, BaseException) and not isinstance(other, CollectionFault):
            raise other
    meta, containers = _dict(record.get("cveMetadata")), _dict(record.get("containers"))
    cna = _dict(containers.get("cna"))
    entry = kev if isinstance(kev, dict) else {}
    described = [
        d
        for d in _dicts(cna.get("descriptions") or cna.get("rejectedReasons"))
        if str(d.get("lang", "")).lower().startswith("en")
    ]
    rows, more = _affected(cna)
    return {
        "id": cve,
        "withdrawn": meta.get("state") == "REJECTED",
        "name": text(entry.get("vulnerabilityName") or cna.get("title"), 200),
        "description": text(
            entry.get("shortDescription") or (described[0].get("value") if described else ""), 1200
        ),
        "published": text(meta.get("datePublished"), 10),
        "severity": _severity([cna, *_dicts(containers.get("adp"))]),
        "affected": rows,
        "affected_more": more,
        # None means I couldn't check, which is not the same as "no".
        "kev": (
            None
            if isinstance(kev, BaseException)
            else _kev_facts(entry) if entry else {"listed": False}
        ),
        "epss": None if isinstance(epss, BaseException) else epss.get(cve, {}),
        "links": _links(cve, cna, entry),
    }


def lookup(
    cve: str, *, transport: Any = None, resolver: Any = None, settings: Settings | None = None
) -> dict[str, Any] | None:
    """All the details of one CVE, or None when no such record exists."""
    if not CVE_ID.fullmatch(cve):
        raise ValueError("not a CVE number")
    settings = settings or Settings(_env_file=None)
    return asyncio.run(_gather(cve, make_client(settings, transport, resolver)))
