"""Celery tasks for Module 5. Only workers hold the channel credentials."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from backend.alerting.channels import channel_report
from backend.alerting.engine import deliver, evaluate, send_test
from backend.config import Settings, get_settings
from backend.database.db import get_session_factory
from backend.database.models import IntegrationRun
from backend.errors import CollectionFault
from backend.integrations import misp, splunk
from backend.scheduler.celery_app import celery_app
from backend.scheduler.jobs import get_coordinator
from backend.scheduler.locks import Coordinator
from backend.security.sanitizer import clean_text, redact
from backend.utils import utcnow

log = logging.getLogger("beacon-tower.alerts")


def run_alerts(
    session_factory: sessionmaker[Session],
    settings: Settings,
    coordinator: Coordinator,
    **kwargs: Any,
) -> dict[str, Any]:
    token = coordinator.acquire_lock("alerts", settings.task_time_limit + 60)
    if token is None:
        return {"status": "skipped", "detail": "another worker is sending alerts"}
    try:
        now = utcnow()
        with session_factory() as session:
            found = evaluate(session, settings, now)
            session.commit()
            sent = deliver(session, settings, now, **kwargs)
            session.commit()
        return {
            "status": "done",
            "new_alerts": found.new_alerts,
            "renotified": found.renotified,
            "sent": sent.sent,
            "failed": sent.failed,
            "throttled": sent.throttled,
            "gave_up": sent.gave_up,
        }
    finally:
        coordinator.release_lock("alerts", token)


def _record(
    session_factory: sessionmaker[Session],
    settings: Settings,
    kind: str,
    include_demo: bool,
    work: Any,
) -> dict[str, Any]:
    run = IntegrationRun(kind=kind, status="error", include_demo=include_demo)
    with session_factory() as session:
        session.add(run)
        session.commit()
        try:
            run.item_count, run.detail = work(session)
            run.status = "ok"
        except Exception as exc:
            fault = exc.error_type if isinstance(exc, CollectionFault) else type(exc).__name__
            run.detail = clean_text(redact(f"{fault}: {exc}", settings.secret_values()), 300)
        run.finished_at = utcnow()
        session.commit()
        return {"status": run.status, "items": run.item_count, "detail": run.detail}


def run_misp_push(
    session_factory: sessionmaker[Session],
    settings: Settings,
    min_confidence: int,
    include_demo: bool,
    limit: int,
    **kwargs: Any,
) -> dict[str, Any]:
    def work(session: Session) -> tuple[int, str]:
        event = misp.build_event(
            session, min_confidence=min_confidence, include_demo=include_demo, limit=limit
        )
        event_id = misp.push_event(settings, event, **kwargs)
        return len(event["Event"]["Attribute"]), f"MISP event {event_id}" if event_id else "pushed"

    return _record(session_factory, settings, "misp", include_demo, work)


def run_splunk_push(
    session_factory: sessionmaker[Session],
    settings: Settings,
    min_confidence: int,
    include_demo: bool,
    limit: int,
    **kwargs: Any,
) -> dict[str, Any]:
    def work(session: Session) -> tuple[int, str]:
        count = splunk.push_indicators(
            session,
            settings,
            min_confidence=min_confidence,
            include_demo=include_demo,
            limit=limit,
            **kwargs,
        )
        return count, "sent to HEC"

    return _record(session_factory, settings, "splunk", include_demo, work)


def run_test(
    session_factory: sessionmaker[Session], settings: Settings, channel: str, **kwargs: Any
) -> dict[str, Any]:
    def work(_session: Session) -> tuple[int, str]:
        result = send_test(settings, channel, **kwargs)
        if result != "ok":
            raise RuntimeError(result)
        return 1, "test message sent"

    return _record(session_factory, settings, f"test:{channel}", True, work)


def publish_channels() -> None:
    """Tell the database which channels this worker can use. The API does not hold the channel
    secrets, so this is how it can show which ones are set up without ever seeing them."""
    try:
        names = [str(c["channel"]) for c in channel_report(get_settings()) if c["configured"]]
        with get_session_factory()() as session:
            session.add(
                IntegrationRun(
                    kind="channels",
                    status="ok",
                    item_count=len(names),
                    detail=",".join(names),
                    finished_at=utcnow(),
                )
            )
            session.commit()
    except Exception:  # a failure here must not stop the worker from starting
        log.warning("could not publish channel status", exc_info=True)


@celery_app.task(name="beacon-tower.evaluate_alerts")
def evaluate_alerts_task() -> dict[str, Any]:
    return run_alerts(get_session_factory(), get_settings(), get_coordinator())


@celery_app.task(name="beacon-tower.test_channel")
def test_channel_task(channel: str) -> dict[str, Any]:
    return run_test(get_session_factory(), get_settings(), channel)


@celery_app.task(name="beacon-tower.push_misp")
def push_misp_task(min_confidence: int, include_demo: bool, limit: int) -> dict[str, Any]:
    return run_misp_push(get_session_factory(), get_settings(), min_confidence, include_demo, limit)


@celery_app.task(name="beacon-tower.push_splunk")
def push_splunk_task(min_confidence: int, include_demo: bool, limit: int) -> dict[str, Any]:
    return run_splunk_push(
        get_session_factory(), get_settings(), min_confidence, include_demo, limit
    )
