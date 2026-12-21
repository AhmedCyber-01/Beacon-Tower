"""Run scoring: pick the indicators that need it, then score and correlate each one."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.database.models import Observable
from backend.scoring.attack import map_pending
from backend.scoring.correlate import correlate_observable
from backend.scoring.engine import rescore


@dataclass
class ScoringStats:
    records_mapped: int = 0
    attack_mappings: int = 0
    scored: int = 0
    links: int = 0


def pending_filter(now: datetime, interval: timedelta) -> ColumnElement[bool]:
    """Never scored, seen again since the last score, or old enough that decay has moved it."""
    return or_(
        Observable.scored_at.is_(None),
        Observable.scored_at < Observable.last_seen,
        Observable.scored_at < now - interval,
    )


def score_pending(session: Session, settings: Settings, now: datetime) -> ScoringStats:
    stats = ScoringStats()
    stats.records_mapped, stats.attack_mappings = map_pending(session, settings.extract_batch_size)
    batch = list(
        session.scalars(
            select(Observable)
            .where(pending_filter(now, timedelta(seconds=settings.rescore_interval_seconds)))
            .order_by(Observable.scored_at.is_not(None), Observable.scored_at, Observable.id)
            .limit(settings.score_batch_size)
        )
    )
    for observable in batch:
        stats.links += correlate_observable(
            session,
            observable,
            now,
            min_sources=settings.correlation_min_sources,
            expiry_days=settings.link_expiry_days,
        )
        rescore(
            session,
            observable,
            now,
            weights=settings.score_weights,
            half_lives=settings.decay_half_life_days,
        )
        stats.scored += 1
    return stats
