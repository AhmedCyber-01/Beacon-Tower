"""Link indicators to malware, actors, campaigns and CVEs, but only when sources agree.

The rule is deliberately plain: an indicator and an entity must appear in the *same
record*, and at least ``min_sources`` independent sources must have published such a
record. One feed saying "this IP is Emotet" is a claim; two unrelated feeds saying it is
a pattern. Links are labelled ``co-mentioned``, which is all the evidence supports: they
do not say who is behind the indicator.

Each link keeps the source ids and a few snippets, plus ``valid_from`` and ``valid_to`` so a
link that stops being reported can fade out instead of being deleted.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import (
    Entity,
    EntityLink,
    EntityMention,
    IntelligenceRecord,
    Observable,
    ObservableSighting,
    Source,
)
from backend.scoring.grades import publisher

MAX_EVIDENCE = 10


def _record_rows(session: Session, observable_id: int) -> list[tuple[str, int, datetime]]:
    """(event_id, source_id, seen_at) for records that count as independent reports."""
    return [
        (event_id, source_id, seen_at)
        for event_id, source_id, seen_at in session.execute(
            select(
                ObservableSighting.event_id,
                ObservableSighting.source_id,
                ObservableSighting.seen_at,
            )
            .join(IntelligenceRecord, IntelligenceRecord.event_id == ObservableSighting.event_id)
            .where(
                ObservableSighting.observable_id == observable_id,
                IntelligenceRecord.duplicate_of.is_(None),
            )
        )
    ]


def _publishers(session: Session, source_ids: set[int]) -> int:
    """How many different organisations are behind these sources."""
    return len({publisher(s) for i in source_ids if (s := session.get(Source, i))})


def _upsert(
    session: Session,
    observable: Observable,
    *,
    entity: Entity | None,
    target: Observable | None,
    kind: str,
    sources: set[int],
    evidence: list[dict],
    first: datetime,
    last: datetime,
    now: datetime,
    expiry: timedelta,
) -> EntityLink:
    publishers = _publishers(session, sources)
    query = select(EntityLink).where(EntityLink.observable_id == observable.id)
    query = query.where(
        EntityLink.entity_id == entity.id if entity else EntityLink.entity_id.is_(None)
    )
    query = query.where(
        EntityLink.target_observable_id == target.id
        if target
        else EntityLink.target_observable_id.is_(None)
    )
    link = session.scalar(query)
    if link is None:
        link = EntityLink(
            observable_id=observable.id,
            entity_id=entity.id if entity else None,
            target_observable_id=target.id if target else None,
            target_kind=kind,
            valid_from=first,
            last_seen=last,
        )
        session.add(link)
    link.source_ids = sorted(sources)
    link.source_count = publishers
    link.evidence = evidence[:MAX_EVIDENCE]
    link.valid_from = min(link.valid_from, first)
    link.last_seen = max(link.last_seen, last)
    link.valid_to = link.last_seen + expiry if now > link.last_seen + expiry else None
    link.is_demo = observable.is_demo
    return link


def correlate_observable(
    session: Session,
    observable: Observable,
    now: datetime,
    *,
    min_sources: int = 2,
    expiry_days: int = 90,
) -> int:
    """Create or refresh links for one indicator. Returns the number of links that qualify."""
    rows = _record_rows(session, observable.id)
    if not rows:
        return 0
    events = {event_id: (source_id, seen_at) for event_id, source_id, seen_at in rows}
    expiry = timedelta(days=expiry_days)
    qualifying = 0

    # indicator <-> malware / threat actor / campaign
    grouped: dict[int, list[tuple[str, int, datetime, str]]] = defaultdict(list)
    for entity_id, event_id, snippet in session.execute(
        select(EntityMention.entity_id, EntityMention.event_id, EntityMention.snippet).where(
            EntityMention.event_id.in_(list(events))
        )
    ):
        source_id, seen_at = events[event_id]
        grouped[entity_id].append((event_id, source_id, seen_at, snippet))
    for entity_id, items in grouped.items():
        sources = {i[1] for i in items}
        if _publishers(session, sources) < min_sources:
            continue
        entity = session.get(Entity, entity_id)
        if entity is None:
            continue
        evidence = [
            {"event_id": e, "source_id": s, "snippet": snip}
            for e, s, _, snip in sorted(items, key=lambda i: i[2])
        ]
        _upsert(
            session,
            observable,
            entity=entity,
            target=None,
            kind=entity.kind,
            sources=sources,
            evidence=evidence,
            first=min(i[2] for i in items),
            last=max(i[2] for i in items),
            now=now,
            expiry=expiry,
        )
        qualifying += 1

    # indicator <-> CVE (a CVE is itself an observable)
    if observable.obs_type != "cve":
        by_cve: dict[int, list[tuple[str, int, datetime, str]]] = defaultdict(list)
        for cve_id, event_id, snippet in session.execute(
            select(Observable.id, ObservableSighting.event_id, ObservableSighting.snippet)
            .join(ObservableSighting, ObservableSighting.observable_id == Observable.id)
            .where(Observable.obs_type == "cve", ObservableSighting.event_id.in_(list(events)))
        ):
            source_id, seen_at = events[event_id]
            by_cve[cve_id].append((event_id, source_id, seen_at, snippet))
        for cve_id, items in by_cve.items():
            sources = {i[1] for i in items}
            target = session.get(Observable, cve_id)
            if _publishers(session, sources) < min_sources or target is None:
                continue
            evidence = [
                {"event_id": e, "source_id": s, "snippet": snip}
                for e, s, _, snip in sorted(items, key=lambda i: i[2])
            ]
            _upsert(
                session,
                observable,
                entity=None,
                target=target,
                kind="cve",
                sources=sources,
                evidence=evidence,
                first=min(i[2] for i in items),
                last=max(i[2] for i in items),
                now=now,
                expiry=expiry,
            )
            qualifying += 1
    return qualifying
