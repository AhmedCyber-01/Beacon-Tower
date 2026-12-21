"""Source reliability.

This rates the *source* (how dependable it has been as a feed). It says nothing
about whether any single claim is true: that is ``claim_status`` on a record,
which only an analyst review changes.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.database.models import AnalystReview, CollectionRun, ReliabilitySnapshot, Source
from backend.utils import utcnow

WINDOW_DAYS = 30
WEIGHTS = {"accuracy": 0.45, "availability": 0.25, "originality": 0.15, "freshness": 0.15}


def historical_accuracy(confirmed: int, refuted: int, prior: float) -> float | None:
    """Smoothed share of confirmed findings; one review cannot swing it to 0 or 1."""
    if confirmed + refuted == 0:
        return None
    return (confirmed + 2 * prior) / (confirmed + refuted + 2)


def freshness_score(last_success: datetime | None, interval: int, now: datetime) -> float:
    """1.0 within two polling intervals, falling to 0.0 at ten intervals."""
    if last_success is None:
        return 0.0
    periods = max(0.0, (now - last_success).total_seconds()) / max(interval, 1)
    return max(0.0, min(1.0, (10 - periods) / 8))


def combine(prior: float, **components: float | None) -> float:
    """Components without data fall back to the operator's baseline rating."""
    total = 0.0
    for name, weight in WEIGHTS.items():
        value = components.get(name)
        total += weight * (prior if value is None else value)
    return round(max(0.0, min(1.0, total)), 4)


def verdict_counts(session: Session, source_id: int) -> tuple[int, int]:
    """Count only the latest review of each event."""
    latest = (
        select(func.max(AnalystReview.id))
        .where(AnalystReview.source_id == source_id)
        .group_by(AnalystReview.event_id)
    )
    rows = session.execute(
        select(AnalystReview.verdict, func.count())
        .where(AnalystReview.id.in_(latest))
        .group_by(AnalystReview.verdict)
    ).all()
    counts = {verdict: count for verdict, count in rows}
    return counts.get("confirmed", 0), counts.get("refuted", 0)


def update_reliability(
    session: Session, source: Source, now: datetime | None = None
) -> ReliabilitySnapshot:
    now = now or utcnow()
    since = now - timedelta(days=WINDOW_DAYS)
    row = session.execute(
        select(
            func.count().filter(CollectionRun.status == "success"),
            func.count().filter(CollectionRun.status == "partial"),
            func.count().filter(CollectionRun.status == "failed"),
            func.coalesce(func.sum(CollectionRun.new_count), 0),
            func.coalesce(func.sum(CollectionRun.updated_count), 0),
            func.coalesce(func.sum(CollectionRun.duplicate_count), 0),
        ).where(CollectionRun.source_id == source.id, CollectionRun.started_at >= since)
    ).one()
    success, partial, failed, new, updated, duplicate = (int(v) for v in row)

    runs = success + partial + failed
    availability = (success + 0.5 * partial) / runs if runs else None
    # "unchanged" items are excluded: re-reading a feed is not duplicate content.
    arrivals = new + updated + duplicate
    duplicate_rate = duplicate / arrivals if arrivals else None
    confirmed, refuted = verdict_counts(session, source.id)
    accuracy = historical_accuracy(confirmed, refuted, source.base_reliability)
    freshness = (
        freshness_score(source.last_successful_run, source.polling_interval, now) if runs else None
    )
    rating = combine(
        source.base_reliability,
        accuracy=accuracy,
        availability=availability,
        originality=None if duplicate_rate is None else 1 - duplicate_rate,
        freshness=freshness,
    )
    source.reliability_rating = rating
    snapshot = ReliabilitySnapshot(
        source_id=source.id,
        computed_at=now,
        rating=rating,
        historical_accuracy=accuracy,
        availability=availability,
        duplicate_rate=duplicate_rate,
        freshness=freshness,
        confirmed_findings=confirmed,
        refuted_findings=refuted,
        runs_sampled=runs,
        last_successful_run=source.last_successful_run,
    )
    session.add(snapshot)
    session.flush()
    return snapshot
