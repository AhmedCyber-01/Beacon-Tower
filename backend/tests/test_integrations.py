"""Module 5 API: watchlists, alerts, exports, TAXII, MISP, Splunk. No real network."""

from __future__ import annotations

import base64
import csv
import io
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from backend.api.taxii_routes import DEMO_ID, REAL_ID, TAXII_MEDIA_TYPE
from backend.database.models import IntegrationRun, Observable
from backend.integrations import export, misp, splunk
from backend.main import create_app
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scheduler import alert_jobs
from backend.scoring.runner import score_pending
from backend.tests.helpers import public_resolver, reply
from backend.tests.pipeline_helpers import ingest, text_item
from backend.utils import utcnow

ADMIN = {"X-API-Key": "test-admin-key"}
READER = {"X-API-Key": "test-read-key"}
SLACK_URL = "https://hooks.slack.com/services/T000/B000/synthetic"


@pytest.fixture
def world(factory, make_source, settings):
    a = make_source(source_name="Feed A", base_reliability=0.9)
    b = make_source(source_name="Feed B", base_reliability=0.8)
    demo = make_source(source_name="SYNTHETIC", is_demo=True)
    ingest(
        factory,
        a,
        text_item("1", "r1", "Emotet at 91.214.124.9 and hxxps://login[.]corp-example[.]com/x"),
    )
    ingest(
        factory, b, text_item("2", "r2", "Second look at 91.214.124.9, Emotet again, CVE-2024-3400")
    )
    ingest(factory, demo, text_item("3", "demo", "demo 203.0.113.77"))
    with factory() as session:
        extract_pending(session, load_lists(), 200)
        score_pending(session, settings, utcnow())
        session.commit()
    return factory


@pytest.fixture
def client(settings, engine, world):
    with TestClient(create_app(settings, engine, seed=False)) as client:
        yield client


# ---- watchlists and alerts API ----------------------------------------------------------


def test_watchlist_crud_needs_admin_and_validates(client):
    body = {"name": "Crown jewels", "min_confidence": 40, "channels": ["slack", "slack"],
            "entries": [{"match_type": "domain", "value": "Corp-Example.com"},
                        {"match_type": "cidr", "value": "10.1.2.3/16"}]}  # fmt: skip
    assert client.post("/api/v1/watchlists", json=body).status_code == 401
    assert client.post("/api/v1/watchlists", json=body, headers=READER).status_code == 403
    created = client.post("/api/v1/watchlists", json=body, headers=ADMIN)
    assert created.status_code == 201
    data = created.json()
    assert data["channels"] == ["slack"]
    assert {(e["match_type"], e["value"]) for e in data["entries"]} == {
        ("domain", "corp-example.com"), ("cidr", "10.1.0.0/16")}  # fmt: skip
    assert client.post("/api/v1/watchlists", json=body, headers=ADMIN).status_code == 409
    wid = data["id"]
    assert client.get(f"/api/v1/watchlists/{wid}", headers=READER).json()["name"] == "Crown jewels"
    assert [w["id"] for w in client.get("/api/v1/watchlists", headers=READER).json()] == [wid]
    body["entries"] = [{"match_type": "value", "value": "91.214.124.9"}]
    updated = client.put(f"/api/v1/watchlists/{wid}", json=body, headers=ADMIN).json()
    assert [e["value"] for e in updated["entries"]] == ["91.214.124.9"]
    assert client.delete(f"/api/v1/watchlists/{wid}", headers=ADMIN).status_code == 204
    assert client.get(f"/api/v1/watchlists/{wid}", headers=READER).status_code == 404


@pytest.mark.parametrize(
    "patch",
    [
        {"channels": ["pager"]},
        {"min_confidence": 101},
        {"name": "bad <script>"},
        {"entries": [{"match_type": "cidr", "value": "nope"}]},
        {"entries": [{"match_type": "domain", "value": "x"}]},
        {"entries": [{"match_type": "shell", "value": "x"}]},
    ],
)
def test_bad_watchlists_are_rejected(client, patch):
    body = {"name": "ok", "entries": [], **patch}
    assert client.post("/api/v1/watchlists", json=body, headers=ADMIN).status_code == 422


def test_alerts_flow_through_the_worker_job_and_show_up_in_the_api(
    client, world, settings, coordinator
):
    client.post("/api/v1/watchlists", headers=ADMIN, json={
        "name": "ips", "channels": ["slack"], "entries": [{"match_type": "value", "value": "91.214.124.9"},
                                                          {"match_type": "cidr", "value": "203.0.113.0/24"}]})  # fmt: skip
    s = settings.model_copy(update={"cred_slack_webhook_url": SecretStr(SLACK_URL)})
    posted = []

    def handler(request):
        posted.append(json.loads(request.content))
        return reply(200, "ok", content_type="text/plain")

    result = alert_jobs.run_alerts(
        world, s, coordinator, transport=httpx.MockTransport(handler), resolver=public_resolver
    )
    assert result["new_alerts"] == 2 and result["sent"] == 2
    assert any("[DEMO DATA]" in p["text"] for p in posted)
    alerts = client.get("/api/v1/alerts", headers=READER).json()
    assert {a["value"] for a in alerts} == {"91[.]214[.]124[.]9", "203[.]0[.]113[.]77"}
    assert all(a["deliveries"][0]["status"] == "sent" for a in alerts)
    demo = next(a for a in alerts if a["is_demo"])
    assert demo["label"] == "DEMO DATA"
    assert len(client.get("/api/v1/alerts?include_demo=false", headers=READER).json()) == 1
    one = client.get(f"/api/v1/alerts/{demo['id']}", headers=READER).json()
    assert one["matched_on"].startswith("range 203.0.113.0/24")
    assert client.get("/api/v1/alerts/9999", headers=READER).status_code == 404
    # Running it again does not alert twice.
    again = alert_jobs.run_alerts(
        world, s, coordinator, transport=httpx.MockTransport(handler), resolver=public_resolver
    )
    assert (again["new_alerts"], again["sent"]) == (0, 0)


def test_alert_job_skips_when_another_worker_holds_the_lock(world, settings, coordinator):
    token = coordinator.acquire_lock("alerts", 60)
    assert alert_jobs.run_alerts(world, settings, coordinator)["status"] == "skipped"
    coordinator.release_lock("alerts", token)


def test_status_never_shows_secrets_and_reads_what_the_worker_published(
    client, world, settings, monkeypatch
):
    status = client.get("/api/v1/integrations/status", headers=READER).json()
    assert (
        not any(c["configured"] for c in status["channels"]) and status["taxii_root"] == "/taxii2/"
    )
    s = settings.model_copy(update={"cred_slack_webhook_url": SecretStr(SLACK_URL)})
    monkeypatch.setattr(alert_jobs, "get_settings", lambda: s)
    monkeypatch.setattr(alert_jobs, "get_session_factory", lambda: world)
    alert_jobs.publish_channels()
    status = client.get("/api/v1/integrations/status", headers=READER).json()
    assert {c["channel"]: c["configured"] for c in status["channels"]}["slack"] is True
    assert "hooks.slack.com" not in json.dumps(status) and "synthetic" not in json.dumps(status)


def test_queue_endpoints_need_admin_and_validate(client, monkeypatch):
    assert client.post("/api/v1/integrations/test/slack", headers=READER).status_code == 403
    assert client.post("/api/v1/integrations/test/pager", headers=ADMIN).status_code == 404

    class Task:
        def delay(self, *args):
            return type("R", (), {"id": "t1"})()

    monkeypatch.setattr(alert_jobs, "test_channel_task", Task())
    monkeypatch.setattr(alert_jobs, "evaluate_alerts_task", Task())
    assert client.post("/api/v1/integrations/test/slack", headers=ADMIN).json()["task_id"] == "t1"
    assert client.post("/api/v1/alerts/evaluate", headers=ADMIN).json()["task_id"] == "t1"
    assert client.get("/api/v1/integrations/runs", headers=READER).status_code == 200


def test_test_channel_job_records_a_run(world, settings):
    s = settings.model_copy(update={"cred_slack_webhook_url": SecretStr(SLACK_URL)})
    good = alert_jobs.run_test(
        world, s, "slack",
        transport=httpx.MockTransport(lambda r: reply(200, "ok", content_type="text/plain")),
        resolver=public_resolver,
    )  # fmt: skip
    bad = alert_jobs.run_test(world, settings, "slack")
    assert good["status"] == "ok" and bad["status"] == "error" and "not configured" in bad["detail"]
    with world() as session:
        kinds = [r.kind for r in session.scalars(select(IntegrationRun))]
    assert kinds == ["test:slack", "test:slack"]


# ---- export -------------------------------------------------------------------------------


def test_csv_cells_cannot_run_as_formulas():
    assert export.csv_safe('=HYPERLINK("http://evil")') == '\'=HYPERLINK("http://evil")'
    assert export.csv_safe("+1") == "'+1" and export.csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert export.csv_safe("91.214.124.9") == "91.214.124.9"


def test_csv_and_json_export_keep_demo_out_unless_asked(client):
    resp = client.get("/api/v1/export/observables?format=csv", headers=READER)
    assert resp.headers["content-type"].startswith("text/csv")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert "attachment" in resp.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(resp.text)))
    assert "91.214.124.9" in {r["value"] for r in rows}
    assert not any(r["demo_data"] == "True" for r in rows)
    with_demo = client.get(
        "/api/v1/export/observables?include_demo=true&defang=true", headers=READER
    ).json()
    values = {r["value"]: r for r in with_demo}
    assert values["203[.]0[.]113[.]77"]["demo_data"] is True
    only_ips = client.get(
        "/api/v1/export/observables?type=ipv4&min_confidence=1", headers=READER
    ).json()
    assert {r["type"] for r in only_ips} == {"ipv4"}
    assert client.get("/api/v1/export/observables?format=xml", headers=READER).status_code == 422
    assert client.get("/api/v1/export/observables").status_code == 401


# ---- TAXII --------------------------------------------------------------------------------

TAXII = "/taxii2/roots/beacon-tower/"


def test_taxii_requires_credentials_and_accepts_api_key_or_basic(client):
    assert client.get("/taxii2/").status_code == 401
    assert client.get("/taxii2/", headers=READER).status_code == 200
    basic = base64.b64encode(b"anyone:test-read-key").decode()
    ok = client.get("/taxii2/", headers={"Authorization": f"Basic {basic}"})
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("application/taxii+json")
    wrong = base64.b64encode(b"anyone:wrong").decode()
    assert client.get("/taxii2/", headers={"Authorization": f"Basic {wrong}"}).status_code == 401
    assert client.get("/taxii2/", headers={"Authorization": "Basic !!!"}).status_code == 401
    assert ok.json()["api_roots"] == [TAXII]


def test_taxii_discovery_and_collections(client):
    assert client.get(TAXII, headers=READER).json()["versions"] == [TAXII_MEDIA_TYPE]
    cols = client.get(f"{TAXII}collections/", headers=READER).json()["collections"]
    assert {c["id"] for c in cols} == {REAL_ID, DEMO_ID}
    assert all(c["can_read"] and not c["can_write"] for c in cols)
    assert (
        client.get(f"{TAXII}collections/{DEMO_ID}/", headers=READER).json()["title"] == "DEMO DATA"
    )
    assert client.get(f"{TAXII}collections/nope/", headers=READER).status_code == 404


def test_taxii_objects_paginate_and_keep_demo_separate(client):
    first = client.get(f"{TAXII}collections/{REAL_ID}/objects/?limit=2", headers=READER).json()
    assert len(first["objects"]) == 2 and first["more"] is True
    got = list(first["objects"])
    token = first["next"]
    while token:
        page = client.get(
            f"{TAXII}collections/{REAL_ID}/objects/?limit=2&next={token}", headers=READER
        ).json()
        got += page["objects"]
        token = page.get("next")
    text = json.dumps(got)
    assert "91.214.124.9" in text and "203.0.113.77" not in text
    demo = client.get(f"{TAXII}collections/{DEMO_ID}/objects/", headers=READER).json()["objects"]
    demo_text = json.dumps(demo)
    assert "203.0.113.77" in demo_text and "91.214.124.9" not in demo_text
    indicators = client.get(
        f"{TAXII}collections/{REAL_ID}/objects/?match[type]=indicator&limit=1000", headers=READER
    ).json()["objects"]
    assert indicators and {o["type"] for o in indicators} == {"indicator"}
    assert (
        client.get(f"{TAXII}collections/{REAL_ID}/objects/?next=abc", headers=READER).status_code
        == 400
    )
    assert (
        client.get(f"{TAXII}collections/{REAL_ID}/objects/?limit=5000", headers=READER).status_code
        == 422
    )


def test_taxii_single_object_and_manifest(client):
    objs = client.get(f"{TAXII}collections/{REAL_ID}/objects/?limit=1000", headers=READER).json()[
        "objects"
    ]
    target = next(o for o in objs if o["type"] == "indicator")
    one = client.get(f"{TAXII}collections/{REAL_ID}/objects/{target['id']}/", headers=READER).json()
    assert one["objects"][0]["id"] == target["id"]
    assert (
        client.get(
            f"{TAXII}collections/{REAL_ID}/objects/indicator--nope/", headers=READER
        ).status_code
        == 404
    )
    manifest = client.get(f"{TAXII}collections/{REAL_ID}/manifest/", headers=READER).json()
    assert manifest["objects"][0]["media_type"].startswith("application/stix+json")
    assert "created" not in json.dumps(manifest)


# ---- MISP and Splunk ----------------------------------------------------------------------


def test_misp_event_maps_types_and_marks_demo(world):
    with world() as session:
        event = misp.build_event(session, min_confidence=0, include_demo=False)["Event"]
        with_demo = misp.build_event(session, min_confidence=0, include_demo=True)["Event"]
    assert event["distribution"] == 0  # my organisation only
    types = {a["type"] for a in event["Attribute"]}
    assert {"ip-dst", "domain", "url", "vulnerability"} <= types
    cve = next(a for a in event["Attribute"] if a["type"] == "vulnerability")
    assert cve["to_ids"] is False
    assert (
        with_demo["info"].startswith("DEMO DATA")
        and {"name": "beacon-tower:demo-data"} in with_demo["Tag"]
    )
    assert not event["info"].startswith("DEMO DATA")
    assert all("DEMO" not in a["comment"] for a in event["Attribute"])


def test_misp_push_endpoint_is_a_dry_run_by_default(client, settings):
    dry = client.post("/api/v1/integrations/misp/push?min_confidence=0", headers=ADMIN).json()
    assert dry["status"] == "dry_run" and dry["attributes"] > 0 and "Event" in dry["event"]
    assert client.post("/api/v1/integrations/misp/push", headers=READER).status_code == 403
    needs_config = client.post("/api/v1/integrations/misp/push?confirm=true", headers=ADMIN)
    assert needs_config.status_code == 409


def test_misp_push_sends_the_key_only_in_the_header(world, settings):
    s = settings.model_copy(
        update={
            "misp_push_url": "http://misp.local",
            "cred_misp_push_api_key": SecretStr("misp-key"),
        }
    )
    seen = {}

    def handler(request):
        seen["url"], seen["auth"] = str(request.url), request.headers["authorization"]
        seen["body"] = request.content.decode()
        return reply(200, {"Event": {"id": "42"}})

    result = alert_jobs.run_misp_push(
        world, s, 0, False, 100, transport=httpx.MockTransport(handler), resolver=public_resolver
    )
    assert result["status"] == "ok" and result["detail"] == "MISP event 42"
    assert seen["url"] == "http://misp.local/events/add" and seen["auth"] == "misp-key"
    assert "misp-key" not in seen["body"]
    failed = alert_jobs.run_misp_push(
        world,
        s,
        0,
        False,
        100,
        transport=httpx.MockTransport(lambda r: reply(403, {})),
        resolver=public_resolver,
    )
    assert failed["status"] == "error" and "misp-key" not in failed["detail"]
    unconfigured = alert_jobs.run_misp_push(world, settings, 0, False, 10)
    assert unconfigured["status"] == "error" and "NW_MISP_PUSH_URL" in unconfigured["detail"]


def test_splunk_push_sends_one_event_per_indicator(world, settings):
    s = settings.model_copy(update={"splunk_hec_url": "http://splunk.local:8088/services/collector/event",
                                    "cred_splunk_hec_token": SecretStr("hec")})  # fmt: skip
    events = []

    def handler(request):
        assert request.headers["authorization"] == "Splunk hec"
        events.append(json.loads(request.content))
        return reply(200, {"text": "Success", "code": 0})

    with world() as session:
        count = splunk.push_indicators(
            session,
            s,
            min_confidence=0,
            include_demo=False,
            transport=httpx.MockTransport(handler),
            resolver=public_resolver,
        )
        total = len(list(session.scalars(select(Observable).where(Observable.is_demo.is_(False)))))
    assert count == len(events) == total
    assert all(e["event"]["demo_data"] is False for e in events)
    result = alert_jobs.run_splunk_push(world, settings, 0, False, 10)
    assert result["status"] == "error" and "NW_SPLUNK_HEC_URL" in result["detail"]


def test_splunk_push_endpoint_checks_configuration(client):
    assert client.post("/api/v1/integrations/splunk/push", headers=ADMIN).status_code == 409
    assert client.post("/api/v1/integrations/splunk/push", headers=READER).status_code == 403
