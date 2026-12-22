"""Celery application. Redis is both broker and result backend.

Workers:  celery -A backend.scheduler.celery_app worker
              -Q collect,maintenance,process,enrich,score,alert
Onion:    celery -A backend.scheduler.celery_app worker -Q onion
Beat:     celery -A backend.scheduler.celery_app beat
"""

from __future__ import annotations

from celery import Celery
from celery.signals import worker_ready

from backend.config import get_settings
from backend.observability import install_celery_hooks

settings = get_settings()

celery_app = Celery(
    "beacon-tower",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "backend.scheduler.jobs",
        "backend.scheduler.pipeline_jobs",
        "backend.scheduler.alert_jobs",
    ],
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],  # never unpickle anything
    timezone="UTC",
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=settings.task_soft_time_limit,
    task_time_limit=settings.task_time_limit,
    task_default_queue="collect",
    # Lets celery-exporter see task events (success, failure, runtime) for the Grafana panels.
    worker_send_task_events=True,
    task_send_sent_event=True,
    task_routes={
        "beacon-tower.dispatch_due_sources": {"queue": "maintenance"},
        "beacon-tower.maintenance": {"queue": "maintenance"},
        "beacon-tower.extract_pending": {"queue": "process"},
        "beacon-tower.enrich_pending": {"queue": "enrich"},
        "beacon-tower.score_pending": {"queue": "score"},
        "beacon-tower.evaluate_alerts": {"queue": "alert"},
        "beacon-tower.test_channel": {"queue": "alert"},
        "beacon-tower.push_misp": {"queue": "alert"},
        "beacon-tower.push_splunk": {"queue": "alert"},
    },
    result_expires=86400,
    # Must exceed the longest retry countdown or Redis re-delivers the task early.
    broker_transport_options={"visibility_timeout": settings.retry_max_seconds * 2},
    broker_connection_retry_on_startup=True,
    task_publish_retry_policy={"max_retries": 2, "interval_start": 0, "interval_max": 1},
    beat_schedule={
        "dispatch-due-sources": {
            "task": "beacon-tower.dispatch_due_sources",
            "schedule": float(settings.scheduler_tick_seconds),
            "options": {"expires": settings.scheduler_tick_seconds},
        },
        "maintenance": {"task": "beacon-tower.maintenance", "schedule": 900.0},
        "extract-pending": {
            "task": "beacon-tower.extract_pending",
            "schedule": 60.0,
            "options": {"expires": 60},
        },
        "enrich-pending": {
            "task": "beacon-tower.enrich_pending",
            "schedule": 120.0,
            "options": {"expires": 120},
        },
        "score-pending": {
            "task": "beacon-tower.score_pending",
            "schedule": 180.0,
            "options": {"expires": 180},
        },
        "evaluate-alerts": {
            "task": "beacon-tower.evaluate_alerts",
            "schedule": 120.0,
            "options": {"expires": 120},
        },
    },
)


@worker_ready.connect
def _prepare_database(**_kwargs) -> None:
    from backend.database.db import init_db

    init_db()
    from backend.scheduler.alert_jobs import publish_channels

    publish_channels()


install_celery_hooks()
