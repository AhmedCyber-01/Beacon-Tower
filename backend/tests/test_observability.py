import io
import json
import logging

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.observability import (
    DatabaseCollector,
    JsonFormatter,
    correlation_id,
    new_correlation_id,
)
from backend.tests.pipeline_helpers import ingest, text_item

READER = {"X-API-Key": "test-read-key"}


@pytest.fixture
def client(settings, engine):
    with TestClient(create_app(settings, engine, seed=False)) as client:
        yield client


def test_correlation_id_is_returned_and_reused_when_harmless(client):
    first = client.get("/health")
    assert len(first.headers["x-request-id"]) == 32
    mine = client.get("/health", headers={"X-Request-ID": "trace-abc-12345"})
    assert mine.headers["x-request-id"] == "trace-abc-12345"
    hostile = client.get("/health", headers={"X-Request-ID": "bad id\nwith newline"})
    assert hostile.headers["x-request-id"] != "bad id"
    assert new_correlation_id("short") != "short"


def test_log_lines_are_json_and_carry_the_correlation_id():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    log = logging.getLogger("beacon-tower.test")
    log.addHandler(handler)
    token = correlation_id.set("abc123abc123")
    try:
        log.warning("something odd", extra={"source_id": 7})
        try:
            raise ValueError("boom")
        except ValueError:
            log.exception("failed")
    finally:
        correlation_id.reset(token)
        log.removeHandler(handler)
    first, second = (json.loads(line) for line in stream.getvalue().splitlines())
    assert first["correlation_id"] == "abc123abc123" and first["source_id"] == 7
    assert first["level"] == "WARNING" and "time" in first
    assert "ValueError: boom" in second["exception"]


def test_metrics_endpoint_exposes_http_and_database_counts(client, factory, make_source):
    source = make_source(source_name="A")
    ingest(factory, source, text_item("1", "R", "bad 91.214.124.9"))
    client.get("/api/v1/sources", headers=READER)
    text = client.get("/metrics").text
    assert (
        'beacon_tower_http_requests_total{method="GET",route="/api/v1/sources",status="200"}'
        in text
    )
    assert "beacon_tower_database_up 1.0" in text
    assert "beacon_tower_records 1.0" in text
    assert "beacon_tower_records_awaiting_extraction 1.0" in text
    assert 'beacon_tower_sources{health="never_run"} 1.0' in text


def test_metrics_survive_a_broken_database(factory):
    class Broken:
        def __call__(self):
            raise RuntimeError("db down")

    families = list(DatabaseCollector(Broken()).collect())  # type: ignore[arg-type]
    assert families[0].name == "beacon_tower_database_up"
    assert families[0].samples[0].value == 0


def test_collector_run_metrics(factory, make_source):
    from datetime import UTC, datetime

    from backend.database.models import CollectionRun

    source = make_source(source_name="Feed M")
    with factory() as session:
        for status in ("success", "success", "failed"):
            session.add(
                CollectionRun(
                    source_id=source,
                    status=status,
                    finished_at=datetime.now(UTC),
                )
            )
        session.commit()
    families = {f.name: f for f in DatabaseCollector(factory).collect()}
    runs = {
        tuple(s.labels.values()): s.value
        for s in families["beacon_tower_collection_runs"].samples
        if s.name.endswith("_total")
    }
    assert runs[("Feed M", "success")] == 2 and runs[("Feed M", "failed")] == 1
    assert families["beacon_tower_collector_last_success_timestamp_seconds"].samples
