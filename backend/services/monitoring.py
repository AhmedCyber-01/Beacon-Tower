"""Dashboard statistics, computed from the database on every request."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.database.models import (
    CollectionErrorLog,
    CollectionRun,
    IntelligenceRecord,
    RawDocument,
    Source,
)
from backend.utils import utcnow

FAILED_STATES = ("failed", "blocked", "misconfigured")


def quota_status(source: Source, now: datetime) -> dict:
    used = source.quota_used if source.quota_date == now.date() else 0
    reset = source.rate_limit_reset_at
    return {
        "daily_quota": source.daily_quota,
        "requests_today": used,
        "rate_limit": source.rate_limit_limit,
        # A remaining count from a window that has already reset is stale.
        "rate_limit_remaining": None if reset and reset <= now else source.rate_limit_remaining,
        "rate_limit_reset_at": reset,
        "cooling_down_until": (
            source.next_allowed_at
            if source.next_allowed_at and source.next_allowed_at > now
            else None
        ),
    }


def dashboard_summary(session: Session, now: datetime | None = None) -> dict:
    now = now or utcnow()
    day_ago = now - timedelta(hours=24)
    count = lambda query: session.scalar(query) or 0  # noqa: E731

    sources = list(session.scalars(select(Source).order_by(Source.source_name)))
    record_counts = dict(
        session.execute(
            select(IntelligenceRecord.source_id, func.count()).group_by(
                IntelligenceRecord.source_id
            )
        ).all()
    )
    run_counts = dict(
        session.execute(
            select(CollectionRun.status, func.count()).group_by(CollectionRun.status)
        ).all()
    )
    total = sum(record_counts.values())
    duplicates = count(
        select(func.count())
        .select_from(IntelligenceRecord)
        .where(IntelligenceRecord.duplicate_of.is_not(None))
    )
    recent_runs = session.execute(
        select(CollectionRun, Source.source_name)
        .join(Source, Source.id == CollectionRun.source_id)
        .order_by(CollectionRun.id.desc())
        .limit(20)
    ).all()
    errors = session.execute(
        select(CollectionErrorLog, Source.source_name)
        .join(Source, Source.id == CollectionErrorLog.source_id)
        .order_by(CollectionErrorLog.id.desc())
        .limit(20)
    ).all()

    return {
        "generated_at": now,
        "totals": {
            "configured_sources": len(sources),
            "active_sources": sum(s.enabled for s in sources),
            "failed_sources": sum(s.enabled and s.health in FAILED_STATES for s in sources),
            "degraded_sources": sum(
                s.enabled and s.health in ("degraded", "rate_limited") for s in sources
            ),
            "successful_jobs": run_counts.get("success", 0),
            "partial_jobs": run_counts.get("partial", 0),
            "failed_jobs": run_counts.get("failed", 0),
            "running_jobs": run_counts.get("running", 0),
            "successful_jobs_24h": count(
                select(func.count())
                .select_from(CollectionRun)
                .where(CollectionRun.status == "success", CollectionRun.started_at >= day_ago)
            ),
            "total_records": total,
            "unique_records": total - duplicates,
            "duplicate_records": duplicates,
            "raw_documents": count(select(func.count()).select_from(RawDocument)),
            "errors_24h": count(
                select(func.count())
                .select_from(CollectionErrorLog)
                .where(CollectionErrorLog.occurred_at >= day_ago)
            ),
            "latest_collection_at": session.scalar(
                select(func.max(CollectionRun.finished_at)).where(
                    CollectionRun.status.in_(("success", "partial"))
                )
            ),
        },
        "sources": [
            {
                "id": s.id,
                "source_name": s.source_name,
                "source_type": s.source_type,
                "enabled": s.enabled,
                "is_demo": s.is_demo,
                "health": s.health,
                "reliability_rating": s.reliability_rating,
                "polling_interval": s.polling_interval,
                "last_attempt_at": s.last_attempt_at,
                "last_successful_run": s.last_successful_run,
                "consecutive_failures": s.consecutive_failures,
                "last_error_type": s.last_error_type,
                "last_error_message": s.last_error_message,
                "records": record_counts.get(s.id, 0),
                "quota": quota_status(s, now),
            }
            for s in sources
        ],
        "recent_runs": [
            {
                "id": r.id,
                "source_name": name,
                "status": r.status,
                "trigger": r.trigger,
                "attempt": r.attempt,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "fetched": r.fetched_count,
                "new": r.new_count,
                "updated": r.updated_count,
                "unchanged": r.unchanged_count,
                "duplicates": r.duplicate_count,
                "rejected": r.rejected_count,
                "error_type": r.error_type,
            }
            for r, name in recent_runs
        ],
        "recent_errors": [
            {
                "id": e.id,
                "source_name": name,
                "occurred_at": e.occurred_at,
                "error_type": e.error_type,
                "message": e.message,
                "item_ref": e.item_ref,
                "retryable": e.retryable,
            }
            for e, name in errors
        ],
    }
