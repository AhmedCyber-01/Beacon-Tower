"""Turn intelligence records into deduplicated observables and entity mentions.

One ``Observable`` row exists per (type, value) across all sources. Each time a record
mentions it, we add a ``sighting`` that stores *where* (field and character span) so the
evidence can be shown later. ``first_seen``, ``last_seen`` and ``source_count`` are kept
up to date from those sightings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database.models import (
    Entity,
    EntityMention,
    IntelligenceRecord,
    Observable,
    ObservableSighting,
    Source,
)
from backend.processors.ioc_extractor import ExtractedIoc, extract_iocs, refanged_text
from backend.processors.ioc_filters import FilterLists, apply_filters
from backend.security.sanitizer import clean_text

FIELDS = ("title", "description", "content")


def _fields_to_scan(record: IntelligenceRecord) -> list[str]:
    """Skip a description that is just a piece of the content, so evidence is not doubled."""
    content = record.content or ""
    return [
        name
        for name in FIELDS
        if not (name == "description" and record.description and record.description in content)
    ]


SNIPPET_RADIUS = 100
# These catalogues list vulnerabilities. Their links go to vendor help pages and their numbers are
# often versions ("2.2.3.1"), so treating those as indicators would accuse the wrong people.
VULNERABILITY_SOURCES = frozenset({"cisa_kev", "cisa_csaf"})
VULNERABILITY_TYPES = frozenset({"cve"})
ENTITY_SEED = Path(__file__).resolve().parent.parent.parent / "data" / "entities.seed.json"


@dataclass
class ExtractionStats:
    records: int = 0
    iocs_found: int = 0
    iocs_kept: int = 0
    new_observables: int = 0
    mentions: int = 0
    dropped: dict[str, int] = field(default_factory=dict)

    def merge(self, other: ExtractionStats) -> None:
        self.records += other.records
        self.iocs_found += other.iocs_found
        self.iocs_kept += other.iocs_kept
        self.new_observables += other.new_observables
        self.mentions += other.mentions
        for reason, count in other.dropped.items():
            self.dropped[reason] = self.dropped.get(reason, 0) + count


def make_snippet(text: str, start: int, end: int) -> str:
    """A short plain-text excerpt around a match. Untrusted, so it is cleaned again."""
    left, right = max(0, start - SNIPPET_RADIUS), min(len(text), end + SNIPPET_RADIUS)
    return clean_text(text[left:right], 400, single_line=True)


def _seen_at(record: IntelligenceRecord) -> datetime:
    """When the world saw it, but never later than when we collected it."""
    if record.published_at and record.published_at <= record.collected_at:
        return record.published_at
    return record.collected_at


def _get_or_create(
    session: Session, ioc: ExtractedIoc, seen: datetime, demo: bool, stats: ExtractionStats
) -> Observable:
    kind = ioc.type.value
    query = select(Observable).where(Observable.obs_type == kind, Observable.value == ioc.value)
    observable = session.scalar(query)
    if observable is not None:
        return observable
    try:
        with session.begin_nested():  # another worker may insert the same value first
            observable = Observable(
                obs_type=kind,
                value=ioc.value,
                first_seen=seen,
                last_seen=seen,
                source_count=0,
                sighting_count=0,
                flags=[],
                is_demo=demo,
            )
            session.add(observable)
            session.flush()
        stats.new_observables += 1
    except IntegrityError:
        observable = session.scalar(query)
        if observable is None:
            raise
    return observable


def _refresh_totals(session: Session, observable: Observable) -> None:
    sightings = ObservableSighting
    count, sources, first, last = session.execute(
        select(
            func.count(sightings.id),
            func.count(func.distinct(sightings.source_id)),
            func.min(sightings.seen_at),
            func.max(sightings.seen_at),
        ).where(sightings.observable_id == observable.id)
    ).one()
    real = session.scalar(
        select(func.count(Source.id)).where(
            Source.id.in_(
                select(sightings.source_id).where(sightings.observable_id == observable.id)
            ),
            Source.is_demo.is_(False),
        )
    )
    observable.sighting_count = count
    observable.source_count = sources
    if first is not None:
        observable.first_seen, observable.last_seen = first, last
    observable.is_demo = not real


def _lists_vulnerabilities(source: Source) -> bool:
    # CISA's news feed repeats the same advisories, with version numbers and patch file hashes.
    return (
        source.source_type in VULNERABILITY_SOURCES
        or urlsplit(source.base_url).hostname == "www.cisa.gov"
    )


def extract_from_record(
    session: Session,
    record: IntelligenceRecord,
    lists: FilterLists,
    types: frozenset[str] | None = None,
) -> ExtractionStats:
    """Extract and store indicators for one record. Safe to run again on the same record."""
    stats = ExtractionStats(records=1)
    source = session.get(Source, record.source_id)
    demo = bool(source and source.is_demo)
    seen = _seen_at(record)
    # Replace this record's earlier sightings so an edited record cannot leave stale ones.
    old = set(
        session.scalars(
            select(ObservableSighting.observable_id).where(
                ObservableSighting.event_id == record.event_id
            )
        )
    )
    session.execute(
        delete(ObservableSighting).where(ObservableSighting.event_id == record.event_id)
    )
    session.execute(delete(EntityMention).where(EntityMention.event_id == record.event_id))
    touched: dict[int, Observable] = {}
    if source and not demo and _lists_vulnerabilities(source):
        types = VULNERABILITY_TYPES

    for field_name in _fields_to_scan(record):
        text = getattr(record, field_name) or ""
        iocs = [i for i in extract_iocs(text) if types is None or i.type in types]
        stats.iocs_found += len(iocs)
        kept, dropped = apply_filters(iocs, lists, demo)
        for reason, count in dropped.items():
            stats.dropped[reason] = stats.dropped.get(reason, 0) + count
        plain = refanged_text(text)
        for ioc in kept:
            observable = _get_or_create(session, ioc, seen, demo, stats)
            exists = session.scalar(
                select(ObservableSighting.id).where(
                    ObservableSighting.observable_id == observable.id,
                    ObservableSighting.event_id == record.event_id,
                    ObservableSighting.field == field_name,
                )
            )
            if exists:
                continue
            session.add(
                ObservableSighting(
                    observable_id=observable.id,
                    event_id=record.event_id,
                    source_id=record.source_id,
                    field=field_name,
                    start=ioc.start,
                    end=ioc.end,
                    snippet=make_snippet(plain, ioc.start, ioc.end),
                    was_defanged=ioc.defanged,
                    seen_at=seen,
                )
            )
            session.flush()
            stats.iocs_kept += 1
            touched[observable.id] = observable

    for observable_id in old - set(touched):  # indicators this record no longer mentions
        earlier = session.get(Observable, observable_id)
        if earlier is not None:
            touched[observable_id] = earlier
    for observable in touched.values():
        _refresh_totals(session, observable)
        if observable.sighting_count == 0:
            session.delete(observable)

    stats.mentions = extract_entities(session, record, seen, demo)
    record.ioc_revision = record.revision
    session.flush()
    return stats


# --- entities (malware families and threat actors) --------------------------------------


def load_entity_seed(path: Path = ENTITY_SEED) -> list[tuple[str, str, list[str]]]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [
        (kind, entry["name"], list(entry.get("aliases", [])))
        for kind in ("malware", "threat-actor", "campaign")
        for entry in data.get(kind, [])
    ]


@dataclass(frozen=True)
class _Pattern:
    kind: str
    name: str
    aliases: tuple[str, ...]
    regex: re.Pattern[str]


def build_entity_patterns(seed: list[tuple[str, str, list[str]]]) -> list[_Pattern]:
    patterns = []
    for kind, name, aliases in seed:
        names = sorted({name, *aliases}, key=len, reverse=True)
        regex = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])")
        patterns.append(_Pattern(kind, name, tuple(aliases), regex))
    return patterns


_PATTERNS: list[_Pattern] | None = None


def entity_patterns() -> list[_Pattern]:
    global _PATTERNS
    if _PATTERNS is None:
        _PATTERNS = build_entity_patterns(load_entity_seed())
    return _PATTERNS


def extract_entities(
    session: Session, record: IntelligenceRecord, seen: datetime, demo: bool
) -> int:
    count = 0
    fields = _fields_to_scan(record)
    for pattern in entity_patterns():
        for field_name in fields:
            text = getattr(record, field_name) or ""
            match = pattern.regex.search(text[:200_000])
            if not match:
                continue
            entity = session.scalar(
                select(Entity).where(Entity.kind == pattern.kind, Entity.name == pattern.name)
            )
            if entity is None:
                entity = Entity(
                    kind=pattern.kind,
                    name=pattern.name,
                    aliases=list(pattern.aliases),
                    first_seen=seen,
                    last_seen=seen,
                    is_demo=demo,
                )
                session.add(entity)
                session.flush()
            else:
                entity.first_seen = min(entity.first_seen, seen)
                entity.last_seen = max(entity.last_seen, seen)
                entity.is_demo = entity.is_demo and demo
            session.add(
                EntityMention(
                    entity_id=entity.id,
                    event_id=record.event_id,
                    source_id=record.source_id,
                    field=field_name,
                    start=match.start(),
                    end=match.end(),
                    snippet=make_snippet(text, match.start(), match.end()),
                )
            )
            count += 1
    return count


def extract_pending(
    session: Session,
    lists: FilterLists,
    limit: int = 200,
    types: frozenset[str] | None = None,
) -> ExtractionStats:
    """Process records that were never extracted, or whose revision moved on."""
    total = ExtractionStats()
    pending = session.scalars(
        select(IntelligenceRecord)
        .where(IntelligenceRecord.ioc_revision < IntelligenceRecord.revision)
        .order_by(IntelligenceRecord.collected_at)
        .limit(limit)
    ).all()
    for record in pending:
        total.merge(extract_from_record(session, record, lists, types))
    return total


__all__ = [
    "ExtractionStats",
    "extract_entities",
    "extract_from_record",
    "extract_pending",
    "load_entity_seed",
    "make_snippet",
]
