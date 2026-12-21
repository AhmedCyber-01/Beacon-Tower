"""Shared helpers for the Module 2 tests. All data is synthetic."""

from __future__ import annotations

from sqlalchemy import select

from backend.database.models import CollectionRun, IntelligenceRecord
from backend.processors.normalizer import RawItem
from backend.processors.pipeline import process_items


def text_item(external_id: str, title: str, content: str, published: str | None = None) -> RawItem:
    return RawItem(
        external_id=external_id,
        raw=content.encode(),
        content_type="text",
        source_url="https://feeds.example.org/item",
        title=title,
        description="",
        content=content,
        published_at=published,
        tags=[],
    )


def ingest(factory, source_id: int, *items: RawItem) -> None:
    with factory() as session:
        from backend.database.models import Source

        source = session.get(Source, source_id)
        run = CollectionRun(source_id=source_id, status="running", trigger="test")
        session.add(run)
        session.flush()
        process_items(session, source, run.id, list(items))
        session.commit()


def records(factory) -> list[IntelligenceRecord]:
    with factory() as session:
        return list(session.scalars(select(IntelligenceRecord).order_by(IntelligenceRecord.title)))
