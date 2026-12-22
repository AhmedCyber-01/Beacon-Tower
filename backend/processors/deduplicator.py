"""Deduplication.

Three levels:
* same source and external id, same content  -> ``unchanged`` (we just saw it again)
* same source and external id, new content   -> ``updated`` (new revision, old raw kept)
* different item, identical normalised text  -> ``duplicate`` (kept for attribution,
  linked to the canonical record through ``duplicate_of``)

This is exact matching after normalisation. It does not detect paraphrases.
"""

from __future__ import annotations

import hashlib
import unicodedata
import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database.models import IntelligenceRecord, RawDocument
from backend.processors.validator import IntelligenceEvent

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://beacon-tower.local/events")
_MUTABLE_FIELDS = (
    "title",
    "description",
    "content",
    "published_at",
    "source_url",
    "content_type",
    "tags",
    "extraction_status",
    "content_hash",
    "source_name",
)


def compute_content_hash(title: str, content: str) -> str:
    def canonical(value: str) -> str:
        return " ".join(unicodedata.normalize("NFKC", value).casefold().split())

    return hashlib.sha256(f"{canonical(title)}\n{canonical(content)}".encode()).hexdigest()


def make_event_id(source_id: int, external_id: str) -> str:
    """Deterministic, so retries of the same item are idempotent."""
    return str(uuid.uuid5(_NAMESPACE, f"{source_id}:{external_id}"))


def _canonical_for(session: Session, content_hash: str, exclude: str) -> IntelligenceRecord | None:
    return session.scalar(
        select(IntelligenceRecord).where(
            IntelligenceRecord.content_hash == content_hash,
            IntelligenceRecord.duplicate_of.is_(None),
            IntelligenceRecord.event_id != exclude,
        )
    )


def _store_raw(session: Session, run_id: int, event: IntelligenceEvent, raw: bytes) -> RawDocument:
    raw_hash = hashlib.sha256(raw).hexdigest()
    existing = session.scalar(
        select(RawDocument).where(
            RawDocument.source_id == event.source_id,
            RawDocument.external_id == event.external_id,
            RawDocument.raw_hash == raw_hash,
        )
    )
    if existing:
        return existing
    document = RawDocument(
        source_id=event.source_id,
        run_id=run_id,
        external_id=event.external_id,
        raw_hash=raw_hash,
        raw_body=raw,
        content_type=event.content_type,
        source_url=event.source_url,
        size_bytes=len(raw),
        collected_at=event.collected_at,
    )
    session.add(document)
    session.flush()
    return document


def _apply(session: Session, run_id: int, event: IntelligenceEvent, raw: bytes) -> str:
    existing = session.scalar(
        select(IntelligenceRecord).where(
            IntelligenceRecord.source_id == event.source_id,
            IntelligenceRecord.external_id == event.external_id,
        )
    )
    if existing is not None:
        existing.seen_count += 1
        existing.last_seen_at = event.collected_at
        if existing.content_hash == event.content_hash:
            session.flush()
            return "unchanged"

        was_canonical = existing.duplicate_of is None
        followers = []
        if was_canonical:
            followers = list(
                session.scalars(
                    select(IntelligenceRecord)
                    .where(IntelligenceRecord.duplicate_of == existing.event_id)
                    .order_by(IntelligenceRecord.collected_at, IntelligenceRecord.event_id)
                )
            )
        raw_document = _store_raw(session, run_id, event, raw)
        target = _canonical_for(session, event.content_hash, existing.event_id)
        existing.duplicate_of = target.event_id if target else None
        for name in _MUTABLE_FIELDS:
            setattr(existing, name, getattr(event, name))
        existing.raw_document_id = raw_document.id
        existing.revision += 1
        existing.claim_status = "unverified"  # the claim changed, so any old verdict is stale
        session.flush()
        if followers:  # the old content still exists elsewhere: promote the oldest copy
            leader = followers[0]
            leader.duplicate_of = None
            session.flush()
            for follower in followers[1:]:
                follower.duplicate_of = leader.event_id
            session.flush()
        return "updated"

    raw_document = _store_raw(session, run_id, event, raw)
    canonical = _canonical_for(session, event.content_hash, event.event_id)
    session.add(
        IntelligenceRecord(
            **event.model_dump(),
            duplicate_of=canonical.event_id if canonical else None,
            raw_document_id=raw_document.id,
            last_seen_at=event.collected_at,
        )
    )
    session.flush()
    return "duplicate" if canonical else "new"


def store_event(session: Session, run_id: int, event: IntelligenceEvent, raw: bytes) -> str:
    """Insert or update one event inside a savepoint; retry once if a worker raced us."""
    for attempt in (1, 2):
        try:
            with session.begin_nested():
                return _apply(session, run_id, event, raw)
        except IntegrityError:
            if attempt == 2:
                raise
    raise AssertionError("unreachable")
