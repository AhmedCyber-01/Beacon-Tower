"""Run one collection job end to end and record exactly what happened."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session, sessionmaker

from backend.collectors.base import FetchResult, SourceConfig
from backend.collectors.registry import SOURCE_TYPES, SourceType
from backend.config import Settings, csv_set
from backend.database.models import CollectionErrorLog, CollectionRun, Source
from backend.errors import CollectionFault, ConfigurationError, TemporaryError
from backend.processors.pipeline import PipelineStats, process_items
from backend.processors.reliability import update_reliability
from backend.security.http_client import RateState, SafeHttpClient
from backend.security.sanitizer import redact
from backend.security.url_guard import Resolver, UrlPolicy, system_resolver
from backend.utils import utcnow

log = logging.getLogger("beacon-tower.runner")


@dataclass
class RunOutcome:
    status: str  # success | partial | failed | skipped
    run_id: int | None = None
    retryable: bool = False
    retry_after: float | None = None
    detail: str = ""


def build_policy(source: Source, settings: Settings) -> UrlPolicy:
    """A source may only narrow the operator's allowlist, never widen it."""
    own = {d.lower() for d in source.allowed_domains} or {
        (urlsplit(source.base_url).hostname or "").lower()
    }
    return UrlPolicy(
        allowed_hosts=frozenset(own) & settings.allowed_domain_set,
        allowed_ports=settings.allowed_port_set,
        private_hosts=csv_set(settings.private_hosts),
        http_hosts=csv_set(settings.http_hosts),
        allow_loopback=settings.allow_loopback,
    )


def _skip(detail: str, retry_after: float | None = None) -> RunOutcome:
    return RunOutcome("skipped", detail=detail, retry_after=retry_after)


def execute_collection(
    source_id: int,
    *,
    session_factory: sessionmaker[Session],
    coordinator,
    settings: Settings,
    trigger: str = "manual",
    task_id: str | None = None,
    attempt: int = 0,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> RunOutcome:
    lock_name = f"source:{source_id}"
    token = coordinator.acquire_lock(lock_name, settings.task_time_limit + 60)
    if token is None:
        return _skip("another worker is collecting this source")
    try:
        return _run_locked(
            source_id,
            session_factory,
            coordinator,
            settings,
            trigger,
            task_id,
            attempt,
            transport,
            resolver,
        )
    finally:
        coordinator.release_lock(lock_name, token)


def _run_locked(
    source_id,
    session_factory,
    coordinator,
    settings,
    trigger,
    task_id,
    attempt,
    transport,
    resolver,
) -> RunOutcome:
    now = utcnow()
    with session_factory() as session:
        source = session.get(Source, source_id)
        if source is None:
            return _skip("source does not exist")
        if not source.enabled:
            return _skip("source is disabled")
        if source.next_allowed_at and source.next_allowed_at > now:
            wait = (source.next_allowed_at - now).total_seconds()
            return _skip("source is cooling down (rate limit or backoff)", wait)
        if source.quota_date != now.date():
            source.quota_date, source.quota_used = now.date(), 0
        if source.daily_quota is not None and source.quota_used >= source.daily_quota:
            session.commit()
            return _skip("daily request quota reached")
        kind: SourceType | None = SOURCE_TYPES.get(source.source_type)
        source.last_attempt_at = now
        run = CollectionRun(
            source_id=source.id,
            status="running",
            trigger=trigger,
            task_id=task_id,
            attempt=attempt,
            started_at=now,
        )
        session.add(run)
        session.commit()
        run_id = run.id
        config = SourceConfig(
            source.id,
            source.source_name,
            source.source_type,
            source.base_url,
            dict(source.options),
            dict(source.cursor),
        )
        policy = build_policy(source, settings)
        budget = None if source.daily_quota is None else source.daily_quota - source.quota_used

    rate = RateState()
    result: FetchResult | None = None
    fault: CollectionFault | None = None
    try:
        if kind is None:
            raise ConfigurationError(f"unknown source type '{config.source_type}'")
        interval = max(
            kind.min_request_interval,
            float(config.options.get("min_request_interval_seconds", 0) or 0),
        )
        client = SafeHttpClient(
            settings,
            policy,
            transport=transport,
            resolver=resolver,
            coordinator=coordinator,
            rate_key=urlsplit(config.base_url).hostname or str(source_id),
            min_interval=interval,
        )
        rate = client.rate
        rate.request_budget = budget
        collector = kind.collector(config, client, settings)
        result = asyncio.run(collector.collect())
    except CollectionFault as exc:
        fault = exc
    except Exception as exc:  # a bug or an unforeseen payload must not kill the worker
        log.exception("collector crashed for source %s", source_id)
        fault = CollectionFault(f"unexpected {type(exc).__name__}: {exc}")
        if type(exc).__name__ == "SoftTimeLimitExceeded":
            fault = TemporaryError("collection exceeded the task time limit")

    try:
        return _persist(session_factory, settings, source_id, run_id, result, fault, rate)
    except Exception as exc:  # database problem: record it in a fresh transaction
        log.exception("persisting results failed for source %s", source_id)
        failure = TemporaryError(f"could not store results ({type(exc).__name__})")
        return _persist(session_factory, settings, source_id, run_id, None, failure, rate)


def _persist(
    session_factory,
    settings: Settings,
    source_id: int,
    run_id: int,
    result: FetchResult | None,
    fault: CollectionFault | None,
    rate: RateState,
) -> RunOutcome:
    secrets = settings.secret_values()
    with session_factory() as session:
        source = session.get(Source, source_id)
        run = session.get(CollectionRun, run_id)
        stats = PipelineStats()
        if result is not None:
            stats = process_items(session, source, run_id, result.items)
            for item_fault in result.item_faults:
                session.add(
                    CollectionErrorLog(
                        source_id=source_id,
                        run_id=run_id,
                        error_type=item_fault.error_type,
                        message=redact(item_fault.message, secrets),
                        item_ref=redact(item_fault.ref, secrets),
                    )
                )
            fault = result.interrupted

        bad = stats.rejected + (len(result.item_faults) if result else 0)
        stored = stats.new + stats.updated + stats.unchanged + stats.duplicate
        if result is None:
            status = "failed"
        elif bad and not stored:
            status = "failed"
            fault = fault or CollectionFault("every item in the response was rejected")
            if fault.error_type == "collection_error":
                fault.error_type = "malformed_response"
        elif fault or bad:
            status = "partial"
        else:
            status = "success"

        finished = utcnow()
        run.status = status
        run.finished_at = finished
        run.fetched_count = stats.fetched + (len(result.item_faults) if result else 0)
        run.new_count, run.updated_count = stats.new, stats.updated
        run.unchanged_count, run.duplicate_count = stats.unchanged, stats.duplicate
        run.rejected_count = bad
        run.http_requests = rate.requests

        if source.quota_date != finished.date():
            source.quota_date, source.quota_used = finished.date(), 0
        source.quota_used += rate.requests
        if rate.limit is not None:
            source.rate_limit_limit = rate.limit
        if rate.remaining is not None:
            source.rate_limit_remaining = rate.remaining
        if rate.reset_at is not None:
            source.rate_limit_reset_at = rate.reset_at
        source.next_allowed_at = None
        if rate.remaining == 0 and rate.reset_at and rate.reset_at > finished:
            source.next_allowed_at = rate.reset_at

        # The cursor moves only together with the stored data (same transaction).
        if result is not None and status != "failed":
            source.cursor = result.cursor
        if status == "success" or (status == "partial" and fault is None):
            source.last_successful_run = finished

        if fault is None:
            source.health = "healthy" if status == "success" else "degraded"
            source.consecutive_failures = 0
            source.last_error_type = source.last_error_message = None
            if bad:
                source.last_error_type = "item_rejected"
                source.last_error_message = f"{bad} item(s) rejected in the last run"
        else:
            message = redact(str(fault), secrets)
            run.error_type, run.error_message = fault.error_type, message
            source.last_error_type, source.last_error_message = fault.error_type, message
            session.add(
                CollectionErrorLog(
                    source_id=source_id,
                    run_id=run_id,
                    error_type=fault.error_type,
                    message=message,
                    retryable=fault.retryable,
                )
            )
            _apply_health(source, fault, finished, settings)

        session.flush()
        update_reliability(session, source, finished)
        session.commit()
        return RunOutcome(
            status=status,
            run_id=run_id,
            retryable=bool(fault and fault.retryable),
            retry_after=fault.retry_after if fault else None,
            detail=source.last_error_message or "",
        )


def _apply_health(source: Source, fault: CollectionFault, now, settings: Settings) -> None:
    if fault.error_type == "rate_limited":
        source.health = "rate_limited"
        wait = fault.retry_after if fault.retry_after is not None else 60
        source.next_allowed_at = now + timedelta(seconds=max(1.0, wait))
        return
    source.consecutive_failures += 1
    if fault.error_type in ("authentication_failed", "access_restricted"):
        # Do not keep knocking on a door that is closed.
        source.health = "blocked"
        source.next_allowed_at = now + timedelta(seconds=settings.blocked_backoff_seconds)
    elif fault.error_type in ("configuration_error", "blocked_url"):
        source.health = "misconfigured"
        source.next_allowed_at = now + timedelta(seconds=settings.blocked_backoff_seconds)
    else:
        source.health = (
            "degraded" if fault.retryable and source.consecutive_failures < 3 else "failed"
        )
        if fault.retry_after:
            source.next_allowed_at = now + timedelta(seconds=fault.retry_after)
