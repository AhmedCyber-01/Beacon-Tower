"""Real Redis and a real Celery worker process."""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import redis

from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import CollectionRun, IntelligenceRecord, Source
from backend.scheduler.locks import RedisCoordinator
from backend.tests.helpers import kev

pytestmark = pytest.mark.services
ROOT = Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def redis_url(tmp_path_factory):
    external = os.environ.get("NW_TEST_REDIS_URL")
    if external:
        yield external
        return
    binary = shutil.which("redis-server")
    if not binary:
        pytest.skip("redis-server is not installed")
    port = free_port()
    process = subprocess.Popen(
        [
            binary,
            "--port",
            str(port),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--dir",
            str(tmp_path_factory.mktemp("redis")),
        ],
        stdout=subprocess.DEVNULL,
    )
    url = f"redis://127.0.0.1:{port}/0"
    for _ in range(100):
        try:
            redis.Redis.from_url(url).ping()
            break
        except redis.ConnectionError:
            time.sleep(0.1)
    yield url
    process.terminate()
    process.wait(10)


def test_redis_locks_and_slots(redis_url):
    c = RedisCoordinator.from_url(redis_url)
    token = c.acquire_lock("x", 30)
    assert token and c.acquire_lock("x", 30) is None
    c.release_lock("x", "someone-else")
    assert c.acquire_lock("x", 30) is None
    c.release_lock("x", token)
    assert c.acquire_lock("x", 30)
    assert c.reserve_slot("host", 0.5) == 0
    assert 0 < c.reserve_slot("host", 0.5) <= 0.5
    time.sleep(0.6)
    assert c.reserve_slot("host", 0.5) == 0


def test_celery_worker_collects_and_retries(redis_url, tmp_path):
    """The source fails once with 503; the worker retries and then succeeds."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hits = []

    class Flaky(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(time.time())
            ok = len(hits) > 1
            body = json.dumps(kev("CVE-2026-0001")).encode() if ok else b"busy"
            self.send_response(200 if ok else 503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Flaky)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_port
    redis.Redis.from_url(redis_url).flushdb() if not os.environ.get("NW_TEST_REDIS_URL") else None

    database = f"sqlite:///{tmp_path / 'celery.db'}"
    engine = make_engine(database)
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        source = Source(
            source_name="flaky",
            source_type="cisa_kev",
            base_url=f"http://localhost:{port}/kev.json",
            enabled=True,
            allowed_domains=["localhost"],
        )
        session.add(source)
        session.commit()
        source_id = source.id

    env = {
        **os.environ,
        "NW_DATABASE_URL": database,
        "NW_REDIS_URL": redis_url,
        "NW_ALLOWED_DOMAINS": "localhost",
        "NW_PRIVATE_HOSTS": "localhost",
        "NW_HTTP_HOSTS": "localhost",
        "NW_ALLOW_LOOPBACK": "true",
        "NW_ALLOWED_PORTS": str(port),
        "NW_RETRY_BASE_SECONDS": "1",
        "NW_EGRESS_PROXY": "",
        "PYTHONPATH": str(ROOT),
    }
    log = open(tmp_path / "worker.log", "w")
    worker = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "celery",
            "-A",
            "backend.scheduler.celery_app",
            "worker",
            "-Q",
            "collect,maintenance",
            "--pool=solo",
            "--loglevel=info",
            "--without-gossip",
            "--without-mingle",
        ],
        cwd=ROOT,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        from celery import Celery

        producer = Celery(broker=redis_url, backend=redis_url)
        producer.send_task("beacon-tower.collect_source", args=[source_id], queue="collect")
        deadline = time.time() + 60
        statuses = []
        while time.time() < deadline:
            with factory() as session:
                statuses = [
                    r.status for r in session.query(CollectionRun).order_by(CollectionRun.id)
                ]
            if statuses and statuses[-1] == "success":
                break
            time.sleep(0.5)
        assert statuses == ["failed", "success"], (tmp_path / "worker.log").read_text()[-4000:]
        with factory() as session:
            assert session.query(IntelligenceRecord).count() == 1
            assert session.query(CollectionRun).all()[-1].trigger == "retry"
        assert hits[1] - hits[0] >= 1  # backed off before retrying
    finally:
        worker.terminate()
        worker.wait(20)
        log.close()
        httpd.shutdown()
        httpd.server_close()
        engine.dispose()
