"""Celery tasks for Module 2: extract indicators, then enrich them."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from backend.config import Settings, get_settings
from backend.database.db import get_session_factory
from backend.enrichment.runner import enrich_pending
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scheduler.celery_app import celery_app
from backend.scheduler.jobs import get_coordinator
from backend.scheduler.locks import Coordinator
from backend.scoring.runner import score_pending
from backend.utils import utcnow

log = logging.getLogger("beacon-tower.pipeline")


def run_extraction(
    session_factory: sessionmaker[Session], settings: Settings, coordinator: Coordinator
) -> dict[str, Any]:
    token = coordinator.acquire_lock("extract", settings.task_time_limit + 60)
    if token is None:
        return {"status": "skipped", "detail": "another worker is extracting"}
    try:
        lists = load_lists(settings.top_sites_file, settings.sinkholes_file)
        with session_factory() as session:
            stats = extract_pending(session, lists, settings.extract_batch_size)
            session.commit()
        return {
            "status": "done",
            "records": stats.records,
            "iocs_found": stats.iocs_found,
            "iocs_kept": stats.iocs_kept,
            "new_observables": stats.new_observables,
            "entity_mentions": stats.mentions,
            "dropped": stats.dropped,
        }
    finally:
        coordinator.release_lock("extract", token)


def run_enrichment(
    session_factory: sessionmaker[Session],
    settings: Settings,
    coordinator: Coordinator,
    **kwargs: Any,
) -> dict[str, Any]:
    token = coordinator.acquire_lock("enrich", settings.task_time_limit + 60)
    if token is None:
        return {"status": "skipped", "detail": "another worker is enriching"}
    try:
        stats = enrich_pending(session_factory, settings, coordinator, **kwargs)
        return {
            "status": "done",
            "looked_up": stats.looked_up,
            "found": stats.found,
            "not_found": stats.not_found,
            "errors": stats.errors,
            "skipped_providers": stats.skipped_providers,
            "paused_providers": stats.paused_providers,
        }
    finally:
        coordinator.release_lock("enrich", token)


def run_scoring(
    session_factory: sessionmaker[Session], settings: Settings, coordinator: Coordinator
) -> dict[str, Any]:
    token = coordinator.acquire_lock("score", settings.task_time_limit + 60)
    if token is None:
        return {"status": "skipped", "detail": "another worker is scoring"}
    try:
        with session_factory() as session:
            stats = score_pending(session, settings, utcnow())
            session.commit()
        return {
            "status": "done",
            "records_mapped": stats.records_mapped,
            "attack_mappings": stats.attack_mappings,
            "scored": stats.scored,
            "links": stats.links,
        }
    finally:
        coordinator.release_lock("score", token)


@celery_app.task(name="beacon-tower.extract_pending")
def extract_pending_task() -> dict[str, Any]:
    return run_extraction(get_session_factory(), get_settings(), get_coordinator())


@celery_app.task(name="beacon-tower.enrich_pending")
def enrich_pending_task() -> dict[str, Any]:
    return run_enrichment(get_session_factory(), get_settings(), get_coordinator())


@celery_app.task(name="beacon-tower.score_pending")
def score_pending_task() -> dict[str, Any]:
    return run_scoring(get_session_factory(), get_settings(), get_coordinator())
