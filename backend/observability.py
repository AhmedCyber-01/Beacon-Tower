"""Structured JSON logs with correlation ids, and Prometheus metrics.

Every log line is one JSON object. Web requests and Celery tasks each get a correlation id
that is attached to every line written while they run, so one request or job can be followed
through the logs. Metrics at ``/metrics`` combine live HTTP counters with counts read from
the database when Prometheus scrapes, which is how worker activity shows up even though the
workers are separate processes.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, Metric
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from backend.database.models import (
    CollectionRun,
    Enrichment,
    IntelligenceRecord,
    Observable,
    Source,
)

correlation_id: ContextVar[str] = ContextVar("correlation_id", default="-")
_VALID_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_STANDARD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "correlation_id": correlation_id.get(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD and not key.startswith("_"):
                entry[key] = value
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    root = logging.getLogger()
    if any(getattr(h, "_beacon_tower", False) for h in root.handlers):
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler._beacon_tower = True  # type: ignore[attr-defined]
    root.handlers = [handler]
    root.setLevel(level)


def new_correlation_id(incoming: str | None = None) -> str:
    """Reuse a caller's id only if it looks harmless, so it cannot inject log content."""
    return incoming if incoming and _VALID_ID.match(incoming) else uuid.uuid4().hex


class DatabaseCollector:
    """Reads counts at scrape time. Cheap queries on indexed columns."""

    def __init__(self, factory: sessionmaker[Session]) -> None:
        self.factory = factory

    def collect(self) -> Iterator[Metric]:
        try:
            with self.factory() as session:
                yield from self._collect(session)
        except Exception:  # a broken database must not break the scrape
            logging.getLogger("beacon-tower.metrics").exception("metrics query failed")
            up = GaugeMetricFamily("beacon_tower_database_up", "1 if the database answered")
            up.add_metric([], 0)
            yield up

    @staticmethod
    def _collect(session: Session) -> Iterator[Metric]:
        up = GaugeMetricFamily("beacon_tower_database_up", "1 if the database answered")
        up.add_metric([], 1)
        yield up

        observables = GaugeMetricFamily(
            "beacon_tower_observables", "Stored indicators", labels=["type", "demo"]
        )
        for kind, demo, count in session.execute(
            select(Observable.obs_type, Observable.is_demo, func.count()).group_by(
                Observable.obs_type, Observable.is_demo
            )
        ):
            observables.add_metric([kind, str(bool(demo)).lower()], count)
        yield observables

        enrichments = GaugeMetricFamily(
            "beacon_tower_enrichments", "Stored enrichment results", labels=["provider", "status"]
        )
        for provider, status, count in session.execute(
            select(Enrichment.provider, Enrichment.status, func.count()).group_by(
                Enrichment.provider, Enrichment.status
            )
        ):
            enrichments.add_metric([provider, status], count)
        yield enrichments

        records = GaugeMetricFamily("beacon_tower_records", "Intelligence records")
        records.add_metric(
            [], session.scalar(select(func.count()).select_from(IntelligenceRecord)) or 0
        )
        yield records
        pending = GaugeMetricFamily(
            "beacon_tower_records_awaiting_extraction", "Records the extractor has not processed"
        )
        pending.add_metric(
            [],
            session.scalar(
                select(func.count())
                .select_from(IntelligenceRecord)
                .where(IntelligenceRecord.ioc_revision < IntelligenceRecord.revision)
            )
            or 0,
        )
        yield pending

        health = GaugeMetricFamily("beacon_tower_sources", "Sources by health", labels=["health"])
        for state, count in session.execute(
            select(Source.health, func.count())
            .where(Source.enabled.is_(True))
            .group_by(Source.health)
        ):
            health.add_metric([state], count)
        yield health

        runs = CounterMetricFamily(
            "beacon_tower_collection_runs",
            "Collector runs by source and result",
            labels=["source", "status"],
        )
        for name, status, count in session.execute(
            select(Source.source_name, CollectionRun.status, func.count())
            .join(Source, Source.id == CollectionRun.source_id)
            .group_by(Source.source_name, CollectionRun.status)
        ):
            runs.add_metric([name, status], count)
        yield runs

        last_ok = GaugeMetricFamily(
            "beacon_tower_collector_last_success_timestamp_seconds",
            "Unix time of each source's last successful run",
            labels=["source"],
        )
        for name, finished in session.execute(
            select(Source.source_name, func.max(CollectionRun.finished_at))
            .join(Source, Source.id == CollectionRun.source_id)
            .where(CollectionRun.status == "success")
            .group_by(Source.source_name)
        ):
            if finished is not None:
                stamp = finished if finished.tzinfo else finished.replace(tzinfo=UTC)
                last_ok.add_metric([name], stamp.timestamp())
        yield last_ok


def install(app: FastAPI, factory: sessionmaker[Session]) -> CollectorRegistry:
    """Add the correlation-id middleware and the /metrics endpoint to an app."""
    configure_logging()
    registry = CollectorRegistry()
    requests = Counter(
        "beacon_tower_http_requests_total",
        "HTTP requests",
        ["method", "route", "status"],
        registry=registry,
    )
    latency = Histogram(
        "beacon_tower_http_request_seconds", "HTTP latency", ["route"], registry=registry
    )
    registry.register(DatabaseCollector(factory))
    log = logging.getLogger("beacon-tower.http")

    @app.middleware("http")
    async def correlate(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        cid = new_correlation_id(request.headers.get("x-request-id"))
        token = correlation_id.set(cid)
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = cid
            return response
        finally:
            route = getattr(request.scope.get("route"), "path", "unmatched")
            elapsed = time.perf_counter() - started
            requests.labels(request.method, route, str(status)).inc()
            latency.labels(route).observe(elapsed)
            log.info(
                "request",
                extra={
                    "method": request.method,
                    "path": route,
                    "status": status,
                    "duration_ms": round(elapsed * 1000, 1),
                },
            )
            correlation_id.reset(token)

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return registry


def install_celery_hooks() -> None:
    """Give every Celery task its own correlation id and JSON logs."""
    from celery import signals

    @signals.setup_logging.connect
    def _logging(**_kwargs: Any) -> None:
        configure_logging()

    @signals.task_prerun.connect
    def _start(task_id: str | None = None, **_kwargs: Any) -> None:
        correlation_id.set(task_id or uuid.uuid4().hex)

    @signals.task_postrun.connect
    def _end(**_kwargs: Any) -> None:
        correlation_id.set("-")
