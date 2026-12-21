"""Enrichment providers.

A provider turns one observable into a small, validated dict. Responses come from
third parties, so nothing is copied through blindly: each provider picks the fields it
wants, coerces numbers and cleans text.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, cast
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.database.models import ObservableSighting, Source
from backend.errors import ConfigurationError, MalformedResponseError, PermanentHTTPError
from backend.processors.ioc_extractor import IocType
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import clean_text
from backend.utils import parse_datetime, utcnow

IP_TYPES = frozenset({IocType.IPV4.value, IocType.IPV6.value})
HASH_TYPES = frozenset({IocType.MD5.value, IocType.SHA1.value, IocType.SHA256.value})
RDAP_JSON = ("application/rdap+json", "application/json")


@dataclass
class ProviderResult:
    status: str  # ok | not_found
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Context:
    settings: Settings
    session: Session
    client: SafeHttpClient | None

    def http(self) -> SafeHttpClient:
        if self.client is None:
            raise ConfigurationError("this provider needs a network client")
        return self.client


def text(value: Any, limit: int = 300) -> str:
    return clean_text(value, limit, single_line=True) if value is not None else ""


def number(value: Any, default: float | None = None) -> float | None:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return default
    return result if result == result and abs(result) < 1e12 else default  # drops NaN and inf


def integer(value: Any) -> int | None:
    result = number(value)
    return None if result is None else int(result)


def parse_json(content: bytes) -> Any:
    try:
        return json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise MalformedResponseError("provider returned invalid JSON") from exc


class Provider:
    name: ClassVar[str]
    types: ClassVar[frozenset[str]]
    hosts: ClassVar[tuple[str, ...]] = ()
    ttl: ClassVar[timedelta] = timedelta(days=7)
    needs_network: ClassVar[bool] = True

    def min_interval(self, settings: Settings) -> float:
        return 1.0

    def availability(self, settings: Settings) -> str | None:
        """``None`` when ready, otherwise the reason it is being skipped."""
        if self.needs_network and not settings.enrich_external:
            return "external lookups are off (set NW_ENRICH_EXTERNAL=true)"
        return None

    async def lookup(
        self, ctx: Context, kind: str, value: str, observable_id: int
    ) -> ProviderResult:
        raise NotImplementedError


class KevProvider(Provider):
    """Is this CVE in CISA's Known Exploited Vulnerabilities list? Answered locally."""

    name = "kev"
    types = frozenset({IocType.CVE.value})
    ttl = timedelta(hours=6)
    needs_network = False

    async def lookup(self, ctx, kind, value, observable_id):
        rows = ctx.session.execute(
            select(Source.source_name, ObservableSighting.seen_at)
            .join(ObservableSighting, ObservableSighting.source_id == Source.id)
            .where(
                ObservableSighting.observable_id == observable_id,
                Source.source_type == "cisa_kev",
                Source.is_demo.is_(False),  # sample data must never make a CVE look exploited
            )
            .order_by(ObservableSighting.seen_at)
        ).all()
        if not rows:
            return ProviderResult("ok", {"in_kev": False})
        return ProviderResult("ok", {"in_kev": True, "listed_by": text(rows[0][0], 120)})


class EpssProvider(Provider):
    name = "epss"
    types = frozenset({IocType.CVE.value})
    hosts = ("api.first.org",)
    ttl = timedelta(days=1)

    async def lookup(self, ctx, kind, value, observable_id):
        client = ctx.http()
        response = await client.get("https://api.first.org/data/v1/epss", params={"cve": value})
        rows = (parse_json(response.content) or {}).get("data") or []
        if not rows or not isinstance(rows[0], dict):
            return ProviderResult("not_found")
        row = rows[0]
        return ProviderResult(
            "ok",
            {
                "epss": number(row.get("epss")),
                "percentile": number(row.get("percentile")),
                "score_date": text(row.get("date"), 20),
            },
        )


class NvdProvider(Provider):
    name = "nvd"
    types = frozenset({IocType.CVE.value})
    hosts = ("services.nvd.nist.gov",)
    ttl = timedelta(days=7)

    def min_interval(self, settings: Settings) -> float:
        # NVD allows 5 requests per 30 s without a key and 50 per 30 s with one.
        return 0.7 if settings.cred_nvd_api_key.get_secret_value() else 6.5

    async def lookup(self, ctx, kind, value, observable_id):
        client = ctx.http()
        key = ctx.settings.cred_nvd_api_key.get_secret_value()
        response = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": value},
            secret_headers={"apiKey": key} if key else None,
        )
        items = (parse_json(response.content) or {}).get("vulnerabilities") or []
        if not items or not isinstance(items[0], dict):
            return ProviderResult("not_found")
        cve = items[0].get("cve") or {}
        data: dict[str, Any] = {"published": text(cve.get("published"), 40)}
        metrics = cve.get("metrics") or {}
        for label, name in (
            ("cvssMetricV40", "4.0"),
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
        ):
            entries = metrics.get(label) or []
            if entries and isinstance(entries[0], dict):
                cvss = entries[0].get("cvssData") or {}
                data.update(
                    cvss_version=name,
                    cvss_score=number(cvss.get("baseScore")),
                    cvss_severity=text(cvss.get("baseSeverity"), 20),
                    cvss_vector=text(cvss.get("vectorString"), 120),
                )
                break
        english = [
            d
            for d in cve.get("descriptions") or []
            if isinstance(d, dict) and d.get("lang") == "en"
        ]
        if english:
            data["description"] = text(english[0].get("value"), 500)
        return ProviderResult("ok", data)


class AbuseIpdbProvider(Provider):
    name = "abuseipdb"
    types = IP_TYPES
    hosts = ("api.abuseipdb.com",)
    ttl = timedelta(days=3)

    def min_interval(self, settings: Settings) -> float:
        return 1.0

    def availability(self, settings):
        return super().availability(settings) or (
            None
            if settings.cred_abuseipdb_api_key.get_secret_value()
            else "no API key (set NW_CRED_ABUSEIPDB_API_KEY)"
        )

    async def lookup(self, ctx, kind, value, observable_id):
        client = ctx.http()
        response = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": value, "maxAgeInDays": 90},
            secret_headers={"Key": ctx.settings.cred_abuseipdb_api_key.get_secret_value()},
        )
        data = (parse_json(response.content) or {}).get("data")
        if not isinstance(data, dict):
            return ProviderResult("not_found")
        return ProviderResult(
            "ok",
            {
                "abuse_confidence": integer(data.get("abuseConfidenceScore")),
                "total_reports": integer(data.get("totalReports")),
                "distinct_reporters": integer(data.get("numDistinctUsers")),
                "last_reported_at": text(data.get("lastReportedAt"), 40),
                "country_code": text(data.get("countryCode"), 2),
                "isp": text(data.get("isp"), 120),
                "usage_type": text(data.get("usageType"), 80),
            },
        )


class VirusTotalProvider(Provider):
    name = "virustotal"
    types = IP_TYPES | HASH_TYPES | {IocType.DOMAIN.value, IocType.URL.value}
    hosts = ("www.virustotal.com",)
    ttl = timedelta(days=7)

    def min_interval(self, settings: Settings) -> float:
        return 15.5  # the free tier allows 4 requests per minute

    def availability(self, settings):
        return super().availability(settings) or (
            None
            if settings.cred_virustotal_api_key.get_secret_value()
            else "no API key (set NW_CRED_VIRUSTOTAL_API_KEY)"
        )

    @staticmethod
    def path(kind: str, value: str) -> str:
        if kind in IP_TYPES:
            return f"ip_addresses/{quote(value, safe='')}"
        if kind == IocType.DOMAIN.value:
            return f"domains/{quote(value, safe='')}"
        if kind == IocType.URL.value:
            return "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return f"files/{value}"

    async def lookup(self, ctx, kind, value, observable_id):
        client = ctx.http()
        try:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/{self.path(kind, value)}",
                secret_headers={
                    "x-apikey": ctx.settings.cred_virustotal_api_key.get_secret_value()
                },
            )
        except PermanentHTTPError as exc:
            if exc.status == 404:
                return ProviderResult("not_found")
            raise
        attributes = ((parse_json(response.content) or {}).get("data") or {}).get("attributes")
        if not isinstance(attributes, dict):
            return ProviderResult("not_found")
        stats = attributes.get("last_analysis_stats") or {}
        return ProviderResult(
            "ok",
            {
                "malicious": integer(stats.get("malicious")),
                "suspicious": integer(stats.get("suspicious")),
                "harmless": integer(stats.get("harmless")),
                "undetected": integer(stats.get("undetected")),
                "reputation": integer(attributes.get("reputation")),
                "last_analysis_date": integer(attributes.get("last_analysis_date")),
            },
        )


class RdapAgeProvider(Provider):
    """Domain age from the registry's RDAP record. Newly registered domains are riskier."""

    name = "whois_age"
    types = frozenset({IocType.DOMAIN.value})
    ttl = timedelta(days=30)
    BASE_HOSTS = ("rdap.org", "rdap.verisign.com", "rdap.publicinterestregistry.org")

    def hosts_for(self, settings: Settings) -> tuple[str, ...]:
        extra = tuple(
            h.strip().lower() for h in settings.enrich_extra_hosts.split(",") if h.strip()
        )
        return self.BASE_HOSTS + extra

    async def lookup(self, ctx, kind, value, observable_id):
        client = ctx.http()
        try:
            response = await client.get(
                f"https://rdap.org/domain/{quote(value, safe='')}", accept=RDAP_JSON
            )
        except PermanentHTTPError as exc:
            if exc.status == 404:
                return ProviderResult("not_found")
            raise
        events = (parse_json(response.content) or {}).get("events") or []
        registered = next(
            (
                parse_datetime(e.get("eventDate"))
                for e in events
                if isinstance(e, dict) and e.get("eventAction") == "registration"
            ),
            None,
        )
        if registered is None:
            return ProviderResult("not_found")
        age = (utcnow() - registered).days
        return ProviderResult(
            "ok",
            {"registered": registered.isoformat(), "age_days": age, "newly_registered": age < 30},
        )


class GeoIpProvider(Provider):
    """Country and ASN from local MaxMind databases. No network access at all."""

    name = "geoip"
    types = IP_TYPES
    ttl = timedelta(days=30)
    needs_network = False

    def availability(self, settings):
        from pathlib import Path

        paths = [p for p in (settings.geoip_city_db, settings.geoip_asn_db) if p]
        if not paths:
            return "no GeoLite2 database (set NW_GEOIP_CITY_DB and/or NW_GEOIP_ASN_DB)"
        if not any(Path(p).is_file() for p in paths):
            return "GeoLite2 database file not found"
        return None

    async def lookup(self, ctx, kind, value, observable_id):
        import maxminddb

        data: dict[str, Any] = {}
        if ctx.settings.geoip_city_db:
            with maxminddb.open_database(ctx.settings.geoip_city_db) as reader:
                record = cast(dict[str, Any], reader.get(value) or {})
            country = record.get("country") or {}
            data["country_code"] = text(country.get("iso_code"), 2)
            data["country"] = text((country.get("names") or {}).get("en"), 80)
            data["city"] = text(((record.get("city") or {}).get("names") or {}).get("en"), 80)
        if ctx.settings.geoip_asn_db:
            with maxminddb.open_database(ctx.settings.geoip_asn_db) as reader:
                record = cast(dict[str, Any], reader.get(value) or {})
            data["asn"] = integer(record.get("autonomous_system_number"))
            data["as_org"] = text(record.get("autonomous_system_organization"), 120)
        return ProviderResult("ok" if any(v for v in data.values()) else "not_found", data)


PROVIDERS: tuple[Provider, ...] = (
    KevProvider(),
    GeoIpProvider(),
    EpssProvider(),
    NvdProvider(),
    AbuseIpdbProvider(),
    VirusTotalProvider(),
    RdapAgeProvider(),
)


def provider_report(settings: Settings) -> list[dict[str, Any]]:
    """What is on, and why anything is off. Never includes a key."""
    report = []
    for provider in PROVIDERS:
        reason = provider.availability(settings)
        report.append(
            {
                "provider": provider.name,
                "enabled": reason is None,
                "skipped_because": reason,
                "types": sorted(provider.types),
                "sends_data_off_machine": provider.needs_network,
            }
        )
    return report


def expiry(provider: Provider, now: datetime | None = None) -> datetime:
    return (now or datetime.now(UTC)) + provider.ttl
