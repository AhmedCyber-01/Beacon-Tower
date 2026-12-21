"""Regenerate data/sample_intelligence.json from the synthetic inputs below."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sqlalchemy import select

from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import IntelligenceRecord
from scripts.load_samples import SAMPLE_FILE, load

NOTICE = (
    "SYNTHETIC DATA. Every organisation, indicator, CVE-style identifier and event "
    "here is invented for testing. Domains use .invalid/.example and IPs use "
    "documentation ranges."
)
BASE = "https://samples.example.org"


def source(name, kind, base_rating):
    return {
        "source_name": name,
        "source_type": kind,
        "base_url": f"{BASE}/{kind}",
        "base_reliability": base_rating,
        "reliability_rating": base_rating,
        "allowed_domains": ["samples.example.org"],
    }


ADVISORY = {
    "id": "SYN-ADV-0001",
    "title": "SYNTHETIC: Authentication bypass in ExampleGateway",
    "summary": "An invented flaw used to test the pipeline.",
    "details": "SYN-CVE-0001 affects ExampleGateway 4.x. Upgrade to 4.9.9. "
    "Observed test indicator: 198[.]51[.]100[.]23",
    "published": "2026-11-20T08:00:00Z",
    "tags": ["synthetic", "advisory"],
}
INPUTS = [
    {
        "source_name": "SYNTHETIC Advisory API",
        "format": "json",
        "source_url": f"{BASE}/advisories/1",
        "payload": ADVISORY,
    },
    {
        "source_name": "SYNTHETIC Advisory API",
        "format": "json",
        "source_url": f"{BASE}/advisories/2",
        "payload": {
            "id": "SYN-ADV-0002",
            "title": "SYNTHETIC: Phishing kit targets Example Logistics",
            "summary": "Invented phishing campaign.",
            "details": "Landing page hxxps://login[.]example-logistics[.]invalid/verify",
            "published": "2026-11-22T12:30:00Z",
            "tags": ["synthetic", "phishing"],
        },
    },
    {
        "source_name": "SYNTHETIC Mirror API",
        "format": "json",
        "source_url": f"{BASE}/mirror/77",
        "payload": {**ADVISORY, "id": "MIRROR-77"},
    },
    {
        "source_name": "SYNTHETIC News Feed",
        "format": "rss",
        "source_url": f"{BASE}/feed.xml",
        "payload": "<rss version='2.0'><channel><title>S</title><item><guid>syn-news-1</guid>"
        "<title>SYNTHETIC: Loader malware seen in test lab</title>"
        f"<link>{BASE}/news/1</link><description>&lt;p&gt;An invented loader contacts "
        "c2[.]synthetic[.]invalid.&lt;/p&gt;</description>"
        "<pubDate>Mon, 23 Nov 2026 09:00:00 GMT</pubDate>"
        "<category>synthetic</category></item></channel></rss>",
    },
    {
        "source_name": "SYNTHETIC Web Advisory",
        "format": "html",
        "source_url": f"{BASE}/page",
        "tags": ["synthetic"],
        "payload": "<html><head><title>SYNTHETIC: Example Water notice</title></head><body>"
        "<script>alert('never runs')</script><p>Invented notice about unusual logins."
        "</p></body></html>",
    },
    {
        "source_name": "SYNTHETIC Channel",
        "format": "text",
        "source_url": f"{BASE}/channel/5",
        "tags": ["synthetic", "unverified"],
        "payload": "SYNTHETIC unverified claim: group 'ExampleCrew' lists Example Health Ltd.\n"
        "No evidence has been provided.",
    },
]
SOURCES = [
    source("SYNTHETIC Advisory API", "cisa_kev", 0.9),
    source("SYNTHETIC Mirror API", "cisa_kev", 0.6),
    source("SYNTHETIC News Feed", "rss", 0.6),
    source("SYNTHETIC Web Advisory", "web_page", 0.5),
    source("SYNTHETIC Channel", "telegram_bot", 0.3),
]


def main() -> None:
    document = {
        "_notice": NOTICE,
        "sources": SOURCES,
        "raw_inputs": INPUTS,
        "normalised_records": [],
    }
    SAMPLE_FILE.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        engine = make_engine(f"sqlite:///{Path(folder) / 'samples.db'}")
        init_db(engine)
        factory = make_session_factory(engine)
        print(load(factory))
        fields = (
            "event_id",
            "source_id",
            "source_name",
            "title",
            "description",
            "content",
            "published_at",
            "collected_at",
            "source_url",
            "content_hash",
            "content_type",
            "tags",
            "extraction_status",
            "duplicate_of",
            "claim_status",
        )
        with factory() as session:
            for record in session.scalars(
                select(IntelligenceRecord).order_by(
                    IntelligenceRecord.source_id, IntelligenceRecord.external_id
                )
            ):
                row = {name: getattr(record, name) for name in fields}
                row["collected_at"] = "2026-12-01T00:00:00+00:00"  # fixed for stable output
                row["published_at"] = row["published_at"] and row["published_at"].isoformat()
                document["normalised_records"].append(row)
        engine.dispose()
    SAMPLE_FILE.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
