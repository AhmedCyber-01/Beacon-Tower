"""Real sockets: a local HTTP server stands in for the sources.

Exercises DNS checking, address pinning, the full pipeline and recovery.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select

from backend.database.models import IntelligenceRecord, Source
from backend.services.runner import execute_collection
from backend.tests.helpers import kev, rss


class Handler(BaseHTTPRequestHandler):
    script: dict = {}
    seen: list = []

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("Host")))
        queue = self.script[self.path.split("?")[0]]
        status, content_type, body = queue.pop(0) if len(queue) > 1 else queue[0]
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Handler.seen, Handler.script = [], {}
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield Handler, httpd.server_port
    httpd.shutdown()
    httpd.server_close()


def test_three_integrations_end_to_end(server, settings, factory, make_source, coordinator):
    handler, port = server
    handler.script = {
        "/kev.json": [
            (503, "text/plain", b"busy"),
            (200, "application/json", json.dumps(kev("CVE-2026-0001")).encode()),
        ],
        "/feed.xml": [(200, "application/rss+xml", rss(("1", "News", "Body")).encode())],
        "/advisory": [(200, "text/html", b"<title>Adv</title><p>Text</p>")],
        "/robots.txt": [(404, "text/plain", b"")],
    }
    local = settings.model_copy(
        update={
            "allowed_domains": "localhost",
            "private_hosts": "localhost",
            "http_hosts": "localhost",
            "allow_loopback": True,
            "allowed_ports": str(port),
        }
    )

    async def loopback(host, _port):
        return ["127.0.0.1"]

    base = f"http://localhost:{port}"
    ids = [
        make_source("cisa_kev", f"{base}/kev.json"),
        make_source("rss", f"{base}/feed.xml"),
        make_source("web_page", f"{base}/advisory", options={"terms_reviewed": True}),
    ]

    def go(source_id):
        return execute_collection(
            source_id,
            session_factory=factory,
            coordinator=coordinator,
            settings=local,
            resolver=loopback,
        )

    first = go(ids[0])
    assert (first.status, first.retryable) == ("failed", True)
    assert [go(i).status for i in ids] == ["success"] * 3
    with factory() as session:
        rows = list(session.scalars(select(IntelligenceRecord)))
        assert {r.content_type for r in rows} == {"json", "rss", "html"}
        assert all(r.source_name == session.get(Source, r.source_id).source_name for r in rows)
    assert all(host == f"localhost:{port}" for _, host in handler.seen)  # pinned, Host kept


def test_loopback_is_blocked_without_the_explicit_exception(
    server, settings, factory, make_source, coordinator
):
    handler, port = server
    strict = settings.model_copy(
        update={
            "allowed_domains": "localhost",
            "http_hosts": "localhost",
            "allowed_ports": str(port),
        }
    )
    source = make_source("cisa_kev", f"http://localhost:{port}/kev.json")
    outcome = execute_collection(
        source, session_factory=factory, coordinator=coordinator, settings=strict
    )
    assert outcome.status == "failed" and handler.seen == []
