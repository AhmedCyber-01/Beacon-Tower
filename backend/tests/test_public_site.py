"""The public site: real feeds in, one JSON answer out, and nothing private or made up."""

import importlib
import threading
from http.server import HTTPServer
from pathlib import Path

import httpx
import pytest

from backend import public_site
from backend.tests.conftest import public_resolver
from backend.tests.helpers import Router, kev

KEV_FILE = "known_exploited_vulnerabilities.json"


def build(routes=None):
    if routes is None:
        routes = {KEV_FILE: dict(body=kev("CVE-2024-3400", "CVE-2025-0001"))}
    router = Router(routes)
    data = public_site.build(transport=router.transport, resolver=public_resolver)
    assert not any("authorization" in request.headers for request in router.requests)
    return data


def test_only_real_data_and_honest_source_health():
    data = build()
    assert {o["value"] for o in data["observables"]["items"]} == {"CVE-2024-3400", "CVE-2025-0001"}
    assert not any(o["is_demo"] for o in data["observables"]["items"])
    assert set(data["observable"]) == {str(o["id"]) for o in data["observables"]["items"]}
    assert {s["source_name"] for s in data["summary"]["sources"]} == set(public_site.SOURCES)
    detail = next(iter(data["observable"].values()))
    assert "exploited" in str(detail["score"]).lower()
    assert data["summary"]["recent_errors"], "a feed that failed has to show as failed"


def test_ids_stay_the_same_between_builds_and_fit_in_javascript():
    first, second = build(), build()
    assert set(first["observable"]) == set(second["observable"])
    assert all(int(i) < 2**53 for i in first["observable"])


def test_no_answer_when_every_feed_is_down():
    with pytest.raises(public_site.NoDataError):
        build({})


@pytest.fixture
def live(monkeypatch):
    module = importlib.reload(importlib.import_module("api.live"))
    server = HTTPServer(("127.0.0.1", 0), module.handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield module, f"http://127.0.0.1:{server.server_port}/api/live"
    server.shutdown()


def test_function_builds_once_and_lets_vercel_cache_it(live, monkeypatch):
    module, url = live
    calls = []
    monkeypatch.setattr(module, "build", lambda: calls.append(1) or b'{"ok":true}')
    for _ in range(3):
        answer = httpx.get(url, trust_env=False)
        assert answer.content == b'{"ok":true}'
        assert "s-maxage=3600" in answer.headers["Cache-Control"]
    assert calls == [1]


def test_function_refuses_input_and_hides_error_details(live, monkeypatch):
    module, url = live
    calls = []

    def fail():
        calls.append(1)
        raise RuntimeError("secret detail")

    monkeypatch.setattr(module, "build", fail)
    for address, status in ((url + "?x=1", 400), (url, 503), (url, 503)):
        answer = httpx.get(address, trust_env=False)
        assert answer.status_code == status
        assert answer.headers["Cache-Control"] == "no-store"
        assert b"secret" not in answer.content
    assert calls == [1], "a failure is remembered for a few minutes"


def test_function_packages_match_the_main_list():
    def pins(path):
        return {x for x in Path(path).read_text().splitlines() if "==" in x and x[0] != "#"}

    assert pins("api/requirements.txt") <= pins("requirements.txt")


def test_exploited_cves_carry_the_day_cisa_listed_them():
    data = build()
    for item in data["observables"]["items"]:
        detail = data["observable"][str(item["id"])]
        kev_days = [s["seen_at"] for s in detail["sightings"] if "KEV" in s["source_name"]]
        assert item["exploited_since"] == detail["exploited_since"] == min(kev_days)
