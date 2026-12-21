from datetime import timedelta

import pytest
from celery.exceptions import Retry

from backend.database.models import CollectionRun, Source
from backend.scheduler import jobs
from backend.scheduler.celery_app import celery_app
from backend.services.runner import RunOutcome
from backend.utils import utcnow


def failed(**kwargs):
    return RunOutcome("failed", retryable=True, **kwargs)


def test_backoff_grows_and_honours_retry_after(settings):
    delays = [jobs.retry_delay(failed(), n, settings, jitter=0) for n in range(4)]
    assert delays == [30, 60, 120, 240]
    assert jobs.retry_delay(failed(retry_after=500), 0, settings, jitter=0) == 501


@pytest.mark.parametrize(
    "outcome,done",
    [
        (RunOutcome("failed", retryable=False), 0),
        (RunOutcome("success"), 0),
        (failed(), 4),
        (failed(retry_after=999_999), 0),
    ],
)
def test_no_retry_cases(settings, outcome, done):
    assert jobs.retry_delay(outcome, done, settings) is None


def test_dispatch_only_due_sources(factory, make_source):
    now = utcnow()
    due = make_source()
    make_source(enabled=False)
    make_source(last_attempt_at=now - timedelta(seconds=10), polling_interval=3600)
    make_source(next_allowed_at=now + timedelta(hours=1))
    onion = make_source("onion")
    sent = []
    assert jobs.dispatch(factory, lambda *a: sent.append(a), now) == [due, onion]
    assert jobs.dispatch(factory, lambda *a: sent.append(a), now) == []


def test_broker_outage_does_not_mark_sources_queued(factory, make_source):
    source = make_source()

    def down(*_):
        raise ConnectionError("broker down")

    with pytest.raises(ConnectionError):
        jobs.dispatch(factory, down)
    with factory() as session:
        assert session.get(Source, source).last_enqueued_at is None


def test_maintenance_closes_orphaned_runs(factory, make_source, settings):
    source = make_source()
    with factory() as session:
        run = CollectionRun(source_id=source, status="running",
                            started_at=utcnow() - timedelta(hours=2))
        session.add(run)
        session.commit()
        run_id = run.id
    assert jobs.run_maintenance(factory, settings)["stale_runs_closed"] == 1
    with factory() as session:
        assert session.get(CollectionRun, run_id).error_type == "worker_lost"


def test_task_retries_retryable_outcomes(monkeypatch):
    monkeypatch.setattr(jobs, "execute_collection", lambda *a, **k: failed())
    monkeypatch.setattr(jobs, "get_session_factory", lambda: None)
    monkeypatch.setattr(jobs, "get_coordinator", lambda: None)
    seen = {}

    def fake_retry(countdown):
        seen["countdown"] = countdown
        return Retry()

    monkeypatch.setattr(jobs.collect_source, "retry", fake_retry)
    with pytest.raises(Retry):
        jobs.collect_source.run(1)
    assert seen["countdown"] >= 30


def test_celery_is_locked_down():
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.task_acks_late
