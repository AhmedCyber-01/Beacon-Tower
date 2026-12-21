"""Load the synthetic sample records into the configured database.

    python -m scripts.load_samples

Creates disabled sources named "SYNTHETIC ..." so sample data is easy to tell
apart from real intelligence. Safe to run more than once.
"""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import select

from backend.database.db import get_session_factory, init_db
from backend.database.models import CollectionRun, Source
from backend.processors.normalizer import (
    RawItem,
    json_bytes,
    parse_feed,
    parse_html_page,
    parse_plain_text,
)
from backend.processors.pipeline import process_items
from backend.utils import utcnow

SAMPLE_FILE = Path(__file__).resolve().parent.parent / "data" / "sample_intelligence.json"


def to_item(entry: dict) -> RawItem:
    kind, url = entry["format"], entry["source_url"]
    if kind == "rss":
        return parse_feed(entry["payload"].encode(), url)[0]
    if kind == "html":
        return parse_html_page(entry["payload"].encode(), url, entry.get("tags"))
    if kind == "text":
        return parse_plain_text(entry["payload"].encode(), url, entry.get("tags"))
    data = entry["payload"]
    return RawItem(
        external_id=data["id"],
        raw=json_bytes(data),
        content_type="json",
        source_url=url,
        title=data["title"],
        description=data["summary"],
        content=data["details"],
        published_at=data["published"],
        tags=data["tags"],
    )


def load(factory, path: Path = SAMPLE_FILE) -> dict:
    document = json.loads(path.read_text(encoding="utf-8"))
    totals = {"new": 0, "updated": 0, "unchanged": 0, "duplicate": 0, "rejected": 0}
    for definition in document["sources"]:
        with factory() as session:
            source = session.scalar(
                select(Source).where(Source.source_name == definition["source_name"])
            )
            if source is None:
                source = Source(**definition, enabled=False, is_demo=True)
                session.add(source)
                session.flush()
            source.is_demo = True  # sample data is always labelled DEMO DATA
            entries = [e for e in document["raw_inputs"] if e["source_name"] == source.source_name]
            run = CollectionRun(source_id=source.id, status="running", trigger="sample")
            session.add(run)
            session.flush()
            stats = process_items(session, source, run.id, [to_item(e) for e in entries])
            run.status = "partial" if stats.rejected else "success"
            run.finished_at = utcnow()
            run.fetched_count = stats.fetched
            for name in totals:
                setattr(run, f"{name}_count", getattr(stats, name))
                totals[name] += getattr(stats, name)
            source.last_successful_run = run.finished_at
            source.health = "healthy"
            session.commit()
    return totals


if __name__ == "__main__":
    init_db()
    print("Loaded synthetic samples:", load(get_session_factory()))
