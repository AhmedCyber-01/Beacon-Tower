"""Failure handling and recovery."""

from datetime import timedelta

import httpx
from sqlalchemy import select

from backend.database.models import (
    CollectionErrorLog,
    CollectionRun,
    IntelligenceRecord,
    Source,
)
from backend.tests.helpers import Router, kev
from backend.utils import utcnow

OK = dict(body=kev("CVE-2026-0001"), headers={"etag": '"v1"'})


def get(factory, model, key):
    with factory() as session:
        return session.get(model, key)


def test_recovers_from_temporary_failure(factory, make_source, run):
    source = make_source("cisa_kev")
    router = Router({"kev": [httpx.ConnectError("down"), dict(status=500), OK]})
    first, second = run(source, router), run(source, router)
    assert first.retryable and second.retryable
    assert get(factory, Source, source).health == "degraded"
    assert get(factory, Source, source).last_successful_run is None
    assert run(source, router).status == "success"
    row = get(factory, Source, source)
    assert (row.health, row.consecutive_failures, row.last_error_message) == ("healthy", 0, None)
    assert row.last_successful_run is not None
    with factory() as session:
        assert [
            r.status for r in session.scalars(select(CollectionRun).order_by(CollectionRun.id))
        ] == ["failed", "failed", "success"]
        assert len(list(session.scalars(select(CollectionErrorLog)))) == 2


def test_three_failures_mark_source_failed(factory, make_source, run):
    source = make_source("cisa_kev")
    for _ in range(3):
        run(source, Router({"kev": dict(status=502)}))
    assert get(factory, Source, source).health == "failed"


def test_malformed_response_keeps_cursor_and_data(factory, make_source, run):
    source = make_source("cisa_kev")
    run(source, Router({"kev": OK}))
    outcome = run(source, Router({"kev": dict(body=b'{"vulnerabilities": [')}))
    assert outcome.status == "failed" and not outcome.retryable
    row = get(factory, Source, source)
    assert row.cursor["etag"] == '"v1"' and row.last_error_type == "malformed_response"
    with factory() as session:
        assert len(list(session.scalars(select(IntelligenceRecord)))) == 1


def test_all_items_rejected_is_a_failure(factory, make_source, run):
    source = make_source("cisa_kev")
    outcome = run(source, Router({"kev": dict(body={"vulnerabilities": [{}, {}]})}))
    assert outcome.status == "failed" and get(factory, Source, source).cursor == {}


def test_rate_limit_pauses_source(factory, make_source, run):
    source = make_source("cisa_kev")
    router = Router({"kev": dict(status=429, headers={"retry-after": "600"})})
    outcome = run(source, router)
    assert outcome.retryable and outcome.retry_after == 600
    row = get(factory, Source, source)
    assert row.health == "rate_limited" and row.consecutive_failures == 0
    assert row.next_allowed_at > utcnow() + timedelta(seconds=590)
    assert run(source, router).status == "skipped"
    assert len(router.requests) == 1


def test_blocked_source_is_left_alone(factory, make_source, run):
    source = make_source("cisa_kev")
    router = Router({"kev": dict(status=403)})
    assert not run(source, router).retryable
    assert run(source, router).status == "skipped" and len(router.requests) == 1
    assert get(factory, Source, source).health == "blocked"


def test_daily_quota(factory, make_source, run):
    source = make_source("cisa_kev", daily_quota=1)
    router = Router({"kev": OK})
    assert run(source, router).status == "success"
    assert run(source, router).status == "skipped"
    assert get(factory, Source, source).quota_used == 1


def test_rate_limit_headers_are_recorded(factory, make_source, run):
    source = make_source("cisa_kev")
    run(
        source,
        Router(
            {
                "kev": dict(
                    body=kev("CVE-2026-0001"),
                    headers={"x-ratelimit-limit": "100", "x-ratelimit-remaining": "99"},
                )
            }
        ),
    )
    row = get(factory, Source, source)
    assert (row.rate_limit_limit, row.rate_limit_remaining) == (100, 99)


def test_concurrent_run_is_skipped(make_source, run, coordinator):
    source = make_source("cisa_kev")
    token = coordinator.acquire_lock(f"source:{source}", 60)
    assert run(source, Router({"kev": OK})).status == "skipped"
    coordinator.release_lock(f"source:{source}", token)
    assert run(source, Router({"kev": OK})).status == "success"


def test_disabled_and_missing_sources(make_source, run):
    assert run(make_source("cisa_kev", enabled=False), Router({})).status == "skipped"
    assert run(999, Router({})).status == "skipped"


def test_crash_is_recorded_not_raised(factory, make_source, run):
    source = make_source("cisa_kev")
    outcome = run(source, Router({"kev": RuntimeError("boom")}))
    assert outcome.status == "failed"
    assert get(factory, CollectionRun, outcome.run_id).finished_at is not None


def test_storage_failure_rolls_back_cursor(factory, make_source, run, monkeypatch):
    from backend.services import runner

    def explode(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(runner, "process_items", explode)
    source = make_source("cisa_kev")
    outcome = run(source, Router({"kev": OK}))
    assert outcome.status == "failed" and outcome.retryable
    assert get(factory, Source, source).cursor == {}


def test_source_allowlist_cannot_exceed_operator_allowlist(factory, make_source, run):
    source = make_source("cisa_kev", base_url="https://not-approved.invalid/kev.json")
    router = Router({"kev": OK})
    run(source, router)
    assert router.requests == []
    assert get(factory, Source, source).last_error_type == "blocked_url"
