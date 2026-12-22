"""Celery tasks: dispatching, collection with retries, and housekeeping."""

from __future__ import annotations

import logging
import random
from datetime import datetime, timedelta
from functools import lru_cache

from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from backend.collectors.registry import SOURCE_TYPES
from backend.config import Settings, get_settings
from backend.database.db import get_session_factory
from backend.database.models import CollectionErrorLog, CollectionRun, Source
from backend.processors.reliability import update_reliability
from backend.scheduler.celery_app import celery_app
from backend.scheduler.locks import RedisCoordinator
from backend.services.runner import RunOutcome, execute_collection
from backend.utils import utcnow

log = logging.getLogger("beacon-tower.jobs")


@lru_cache
def get_coordinator() -> RedisCoordinator:
    return RedisCoordinator.from_url(get_settings().redis_url)


def retry_delay(
    outcome: RunOutcome, retries_done: int, settings: Settings, jitter: float | None = None
) -> int | None:
    """Seconds until the next attempt, or ``None`` when Celery should not retry.

    Exponential backoff with jitter, never sooner than the source asked for. Very
    long waits are left to the scheduler (``next_allowed_at``).
    """
    if not outcome.retryable or retries_done >= settings.max_retries:
        return None
    if outcome.retry_after and outcome.retry_after > settings.retry_max_seconds:
        return None
    if jitter is None:
        jitter = random.random()  # noqa: S311  (spreads retries out, not a security use)
    backoff = settings.retry_base_seconds * (2**retries_done) * (1 + 0.25 * jitter)
    floor = (outcome.retry_after or 0) + 1
    return int(min(settings.retry_max_seconds, max(backoff, floor)))


def enqueue_collection(source_id: int, source_type: str, trigger: str) -> str:
    kind = SOURCE_TYPES.get(source_type)
    result = collect_source.apply_async(
        args=[source_id],
        kwargs={"trigger": trigger},
        queue=kind.queue if kind else "collect",
    )
    return result.id


@celery_app.task(bind=True, name="beacon-tower.collect_source", max_retries=None)
def collect_source(self, source_id: int, trigger: str = "schedule") -> dict:
    settings = get_settings()
    try:
        outcome = execute_collection(
            source_id,
            session_factory=get_session_factory(),
            coordinator=get_coordinator(),
            settings=settings,
            trigger="retry" if self.request.retries else trigger,
            task_id=self.request.id,
            attempt=self.request.retries,
        )
    except (OperationalError, RedisError) as exc:  # database or Redis briefly away
        outcome = RunOutcome(
            "failed", retryable=True, detail=f"infrastructure unavailable ({type(exc).__name__})"
        )
    delay = retry_delay(outcome, self.request.retries, settings)
    if delay is not None:
        log.warning("source %s failed temporarily; retrying in %ss", source_id, delay)
        raise self.retry(countdown=delay)
    return {
        "source_id": source_id,
        "status": outcome.status,
        "run_id": outcome.run_id,
        "detail": outcome.detail,
    }


def find_due_sources(session: Session, now: datetime) -> list[Source]:
    due = []
    for source in session.scalars(select(Source).where(Source.enabled.is_(True))):
        if source.next_allowed_at and source.next_allowed_at > now:
            continue
        marks = [t for t in (source.last_attempt_at, source.last_enqueued_at) if t]
        if marks and now - max(marks) < timedelta(seconds=source.polling_interval):
            continue
        due.append(source)
    return due


def dispatch(factory: sessionmaker[Session], enqueue, now: datetime | None = None) -> list[int]:
    now = now or utcnow()
    with factory() as session:
        due = [(s.id, s.source_type) for s in find_due_sources(session, now)]
    sent = []
    for source_id, source_type in due:
        enqueue(source_id, source_type, "schedule")
        with factory() as session:  # marked only after the broker accepted the task
            session.get(Source, source_id).last_enqueued_at = now
            session.commit()
        sent.append(source_id)
    return sent


@celery_app.task(name="beacon-tower.dispatch_due_sources")
def dispatch_due_sources() -> list[int]:
    return dispatch(get_session_factory(), enqueue_collection)


def run_maintenance(
    factory: sessionmaker[Session], settings: Settings, now: datetime | None = None
) -> dict:
    """Close runs orphaned by a dead worker and refresh reliability ratings."""
    now = now or utcnow()
    cutoff = now - timedelta(seconds=settings.task_time_limit + 120)
    with factory() as session:
        stale = list(
            session.scalars(
                select(CollectionRun).where(
                    CollectionRun.status == "running", CollectionRun.started_at < cutoff
                )
            )
        )
        for run in stale:
            run.status, run.finished_at = "failed", now
            run.error_type = "worker_lost"
            run.error_message = "run never finished; the worker probably stopped"
            session.add(
                CollectionErrorLog(
                    source_id=run.source_id,
                    run_id=run.id,
                    error_type="worker_lost",
                    message=run.error_message,
                    retryable=True,
                )
            )
        session.flush()
        sources = list(session.scalars(select(Source)))
        for source in sources:
            update_reliability(session, source, now)
        session.commit()
    return {"stale_runs_closed": len(stale), "sources_rated": len(sources)}


@celery_app.task(name="beacon-tower.maintenance")
def maintenance() -> dict:
    return run_maintenance(get_session_factory(), get_settings())
