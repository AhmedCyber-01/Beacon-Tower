import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.tests.helpers import Router, kev

ADMIN = {"X-API-Key": "test-admin-key"}
READER = {"X-API-Key": "test-read-key"}


@pytest.fixture
def queued():
    return []


@pytest.fixture
def client(settings, engine, queued):
    app = create_app(settings, engine, enqueue=lambda *a: queued.append(a) or "task-1", seed=False)
    with TestClient(app) as client:
        yield client


def new_source(**changes):
    return {
        "source_name": "KEV",
        "source_type": "cisa_kev",
        "base_url": "https://feeds.example.org/kev.json",
        "enabled": True,
        **changes,
    }


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/sources",
        "/api/v1/records",
        "/api/v1/errors",
        "/api/v1/dashboard/summary",
        "/api/v1/runs",
    ],
)
def test_authentication_required(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get(path, headers=READER).status_code == 200


def test_reader_cannot_write(client):
    assert client.post("/api/v1/sources", json=new_source(), headers=READER).status_code == 403


def test_source_crud(client, queued):
    created = client.post("/api/v1/sources", json=new_source(), headers=ADMIN)
    assert created.status_code == 201, created.text
    body = created.json()
    for name in (
        "source_name",
        "source_type",
        "base_url",
        "enabled",
        "polling_interval",
        "authentication_method",
        "last_successful_run",
        "reliability_rating",
    ):
        assert name in body
    sid = body["id"]
    assert client.post("/api/v1/sources", json=new_source(), headers=ADMIN).status_code == 422
    assert client.post(f"/api/v1/sources/{sid}/collect", headers=ADMIN).status_code == 202
    assert queued == [(sid, "cisa_kev", "api")]
    off = client.patch(f"/api/v1/sources/{sid}", json={"enabled": False}, headers=ADMIN)
    assert off.json()["enabled"] is False
    assert client.post(f"/api/v1/sources/{sid}/collect", headers=ADMIN).status_code == 409
    assert client.get("/api/v1/sources/999", headers=ADMIN).status_code == 404


@pytest.mark.parametrize(
    "changes",
    [
        {"base_url": "https://evil.invalid/x"},
        {"base_url": "https://169.254.169.254/x"},
        {"base_url": "http://feeds.example.org/x"},
        {"base_url": "https://feeds.example.org:22/x"},
        {"allowed_domains": ["evil.invalid"]},
        {"source_type": "nope"},
        {"polling_interval": 60},
        {"options": {"api_key": "x"}},
        {"source_type": "otx"},  # would send the OTX key to an unapproved host
        {"source_type": "web_page"},
        {"source_type": "telegram_bot", "base_url": "https://api.telegram.org"},
        {"source_type": "onion", "base_url": "http://example.com/"},
        {"options": {"urls": "https://feeds.example.org"}},
        {"unknown_field": 1},
    ],
)
def test_unsafe_source_configs_rejected(client, changes):
    response = client.post("/api/v1/sources", json=new_source(**changes), headers=ADMIN)
    assert response.status_code == 422, response.text


def test_terms_review_required_to_enable(client):
    body = new_source(
        source_type="ransomware_live",
        base_url="https://api.ransomware.live/v2/recentvictims",
        enabled=False,
    )
    sid = client.post("/api/v1/sources", json=body, headers=ADMIN).json()["id"]
    url = f"/api/v1/sources/{sid}"
    assert client.patch(url, json={"enabled": True}, headers=ADMIN).status_code == 422
    ok = client.patch(
        url, json={"enabled": True, "options": {"terms_reviewed": True}}, headers=ADMIN
    )
    assert ok.status_code == 200


def test_records_reviews_reliability_and_dashboard(client, run):
    first = client.post("/api/v1/sources", json=new_source(), headers=ADMIN).json()["id"]
    second = client.post(
        "/api/v1/sources", json=new_source(source_name="Mirror"), headers=ADMIN
    ).json()["id"]
    empty = client.get("/api/v1/dashboard/summary", headers=READER).json()["totals"]
    assert empty["total_records"] == 0 and empty["latest_collection_at"] is None

    router = Router({"kev": dict(body=kev("CVE-2026-0001", "CVE-2026-0002"))})
    run(first, router)
    run(second, router)
    run(first, Router({"kev": dict(status=500)}))

    totals = client.get("/api/v1/dashboard/summary", headers=READER).json()["totals"]
    assert (totals["total_records"], totals["unique_records"], totals["duplicate_records"]) == (
        4,
        2,
        2,
    )
    assert (totals["successful_jobs"], totals["failed_jobs"], totals["errors_24h"]) == (2, 1, 1)
    assert totals["active_sources"] == 2 and totals["latest_collection_at"]

    page = client.get("/api/v1/records", headers=READER).json()
    assert page["total"] == 2
    assert (
        client.get("/api/v1/records?include_duplicates=true", headers=READER).json()["total"] == 4
    )
    assert client.get("/api/v1/records?q=CVE-2026-0002", headers=READER).json()["total"] == 1
    assert client.get("/api/v1/records?tag=cve-2026-0001", headers=READER).json()["total"] == 1
    assert client.get("/api/v1/records?q=%25", headers=READER).json()["total"] == 0

    event = page["items"][0]["event_id"]
    detail = client.get(f"/api/v1/records/{event}", headers=READER).json()
    assert {a["source_name"] for a in detail["attributions"]} == {"KEV", "Mirror"}

    review = {"verdict": "refuted", "analyst": "tester"}
    assert (
        client.post(f"/api/v1/records/{event}/reviews", json=review, headers=READER).status_code
        == 403
    )
    reviewed = client.post(f"/api/v1/records/{event}/reviews", json=review, headers=ADMIN)
    assert reviewed.json()["claim_status"] == "refuted"
    history = client.get(f"/api/v1/sources/{first}/reliability", headers=READER).json()
    assert history[0]["refuted_findings"] == 1 and history[0]["historical_accuracy"] < 0.5

    raw = client.get(f"/api/v1/records/{event}/raw", headers=ADMIN)
    assert raw.headers["content-type"] == "application/octet-stream"
    assert raw.headers["content-disposition"].startswith("attachment")
    assert client.get(f"/api/v1/records/{event}/raw", headers=READER).status_code == 403


def test_dashboard_assets_and_headers(client):
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert "script-src 'self'" in page.headers["content-security-policy"]
    script = client.get("/static/app.js").text
    assert "innerHTML" not in script and "eval(" not in script
    assert client.get("/health").json() == {"status": "ok"}


def test_dashboard_files_are_all_self_hosted(client):
    """The 3D library and fonts ship with the app, so the strict CSP can stay."""
    page = client.get("/dashboard")
    assert "font-src 'self'" in page.headers["content-security-policy"]
    assert "Beacon-Tower" in page.text
    assert "http://" not in page.text and "https://" not in page.text
    for path in (
        "scene.js",
        "lighthouse.js",
        "lighthouse/layout.js",
        "lighthouse/sky.webp",
        "lighthouse/island.webp",
        "lighthouse/buoys.webp",
        "lighthouse/beam.webp",
        "lighthouse/on.webp",
        "lighthouse/failing.webp",
        "lighthouse/still.webp",
        "lighthouse/water.webm",
        "vendor/three.min.js",
        "fonts/archivo.woff2",
        "styles.css",
    ):
        assert client.get(f"/static/{path}").status_code == 200, path
    assert "media-src 'self'" in client.get("/dashboard").headers["Content-Security-Policy"]
    for name in ("scene.js", "lighthouse.js"):
        script = client.get(f"/static/{name}").text
        assert "innerHTML" not in script and "eval(" not in script


def test_unset_keys_deny_everything(settings, engine):
    blank = type(settings.admin_api_key)("")
    locked = settings.model_copy(update={"admin_api_key": blank, "read_api_key": blank})
    with TestClient(create_app(locked, engine, seed=False)) as client:
        assert client.get("/api/v1/sources", headers={"X-API-Key": ""}).status_code == 401


def test_seed_file_loads(engine, factory, settings):
    from backend.config import Settings
    from backend.services.source_service import seed_sources

    defaults = Settings(_env_file=None)
    with factory() as session:
        assert seed_sources(session, defaults, "data/sources.default.json") == 8
        assert seed_sources(session, defaults, "data/sources.default.json") == 0


def test_dashboard_reads_need_no_key_but_nothing_else_does(client):
    assert client.get("/dashboard-api/summary").status_code == 200
    assert client.get("/dashboard-api/records?limit=5").status_code == 200
    # Everything else still needs a key, and writes still need the admin key.
    assert client.get("/api/v1/sources").status_code == 401
    assert client.post("/dashboard-api/summary").status_code == 405
    assert client.get("/dashboard-api/records?limit=500").status_code == 422


def test_dashboard_open_read_can_be_switched_off(settings, engine):
    closed = settings.model_copy(update={"dashboard_open_read": False})
    with TestClient(create_app(closed, engine, seed=False)) as client:
        assert client.get("/dashboard-api/summary").status_code == 404
