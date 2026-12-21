"""Raw item -> normalise -> validate -> deduplicate -> store."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from backend.database.models import CollectionErrorLog, Source
from backend.processors.deduplicator import compute_content_hash, make_event_id, store_event
from backend.processors.normalizer import RawItem, normalize_item
from backend.processors.validator import RecordValidationError, validate_record
from backend.security.sanitizer import clean_text, redact
from backend.utils import utcnow

MAX_LOGGED_ITEM_ERRORS = 100


@dataclass
class PipelineStats:
    fetched: int = 0
    new: int = 0
    updated: int = 0
    unchanged: int = 0
    duplicate: int = 0
    rejected: int = 0
    errors: list[str] = field(default_factory=list)


def bounded_external_id(value: object) -> str:
    text = clean_text(value, single_line=True)
    if len(text) > 512:
        return "sha256:" + hashlib.sha256(text.encode()).hexdigest()
    return text


def process_items(
    session: Session,
    source: Source,
    run_id: int,
    items: list[RawItem],
    collected_at: datetime | None = None,
) -> PipelineStats:
    collected_at = collected_at or utcnow()
    stats = PipelineStats(fetched=len(items))
    for item in items:
        external_id = ""
        try:
            external_id = bounded_external_id(item.external_id)
            fields = normalize_item(item, fallback_url=source.base_url)
            if fields["extraction_status"] == "failed":
                raise RecordValidationError("no extractable text content")
            event = validate_record(
                {
                    **fields,
                    "event_id": make_event_id(source.id, external_id),
                    "source_id": source.id,
                    "source_name": source.source_name,
                    "external_id": external_id,
                    "collected_at": collected_at,
                    "content_hash": compute_content_hash(fields["title"], fields["content"]),
                }
            )
            outcome = store_event(session, run_id, event, item.raw)
            setattr(stats, outcome, getattr(stats, outcome) + 1)
        except (
            RecordValidationError,
            IntegrityError,
            DataError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            stats.rejected += 1
            if len(stats.errors) < MAX_LOGGED_ITEM_ERRORS:
                message = redact(f"{type(exc).__name__}: {exc}")
                stats.errors.append(message)
                session.add(
                    CollectionErrorLog(
                        source_id=source.id,
                        run_id=run_id,
                        error_type="item_rejected",
                        message=message,
                        item_ref=external_id[:600] or None,
                    )
                )
    session.flush()
    return stats
