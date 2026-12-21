"""Module 3 API, job and STIX tests."""

from __future__ import annotations

import json

import pytest
import stix2
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.database.models import Observable
from backend.main import create_app
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scheduler.pipeline_jobs import run_scoring
from backend.stix.exporter import build_bundle
from backend.tests.pipeline_helpers import ingest, text_item

READER = {"X-API-Key": "test-read-key"}
ADMIN = {"X-API-Key": "test-admin-key"}
IP = "91.214.124.9"


@pytest.fixture
def scored(factory, make_source, settings, coordinator):
    a = make_source(source_name="Feed A", base_reliability=0.9)
    b = make_source(source_name="Feed B", base_reliability=0.7)
    demo = make_source(source_name="SYNTHETIC demo", is_demo=True)
    ingest(
        factory,
        a,
        text_item("1", "Emotet wave", f"Emotet spearphishing campaign uses {IP} and CVE-2024-3400"),
    )
    ingest(
        factory,
        b,
        text_item(
            "2", "Second report", f"Emotet C2 at {IP}; a second-stage payload; CVE-2024-3400"
        ),
    )
    ingest(factory, demo, text_item("3", "Demo", "demo-only 203.0.113.77 and Lazarus Group"))
    with factory() as session:
        extract_pending(session, load_lists(), 200)
        session.commit()
    assert run_scoring(factory, settings, coordinator)["status"] == "done"
    return factory


@pytest.fixture
def client(settings, engine, scored):
    with TestClient(create_app(settings, engine, seed=False)) as client:
        yield client


def ip_id(factory) -> int:
    with factory() as session:
        return session.scalars(select(Observable).where(Observable.value == IP)).one().id


def test_job_reports_what_it_did_and_skips_when_locked(scored, settings, coordinator):
    token = coordinator.acquire_lock("score", 60)
    assert run_scoring(scored, settings, coordinator)["status"] == "skipped"
    coordinator.release_lock("score", token)
    assert run_scoring(scored, settings, coordinator)["scored"] == 0


def test_score_endpoint_explains_the_number(client, scored):
    body = client.get(f"/api/v1/observables/{ip_id(scored)}/score", headers=READER).json()
    assert 0 < body["score"] <= 100
    assert body["formula_version"] == "1"
    assert body["components"]["corroboration"]["detail"] == ["2 independent source(s)"]
    assert body["components"]["reliability"]["detail"][0].startswith("Feed A: grade A")
    assert body["history"][0]["score"] == body["score"]
    assert body["is_demo"] is False and body["label"] is None


def test_demo_scores_are_labelled(client, scored):
    with scored() as session:
        demo_id = (
            session.scalars(select(Observable).where(Observable.value == "203.0.113.77")).one().id
        )
    body = client.get(f"/api/v1/observables/{demo_id}/score", headers=READER).json()
    assert body["is_demo"] is True and body["label"] == "DEMO DATA"


def test_links_endpoint_shows_evidence_from_both_sources(client, scored):
    links = client.get(f"/api/v1/observables/{ip_id(scored)}/links", headers=READER).json()
    by_kind = {link["kind"]: link for link in links}
    assert {"malware", "cve"} <= set(by_kind)
    emotet = by_kind["malware"]
    assert emotet["target_name"] == "Emotet" and emotet["source_count"] == 2
    assert {e["source_name"] for e in emotet["evidence"]} == {"Feed A", "Feed B"}
    assert by_kind["cve"]["target_name"] == "CVE-2024-3400"


def test_attack_endpoint_returns_technique_with_snippet(client, scored):
    rows = client.get(f"/api/v1/observables/{ip_id(scored)}/attack", headers=READER).json()
    ids = {r["technique_id"] for r in rows}
    assert {"T1566", "T1105"} <= ids
    assert all(r["snippet"] and r["matched_rule"] for r in rows)
    techniques = client.get("/api/v1/attack/techniques", headers=READER).json()
    assert any(t["technique_id"] == "T1566" and t["records"] == 1 for t in techniques)
    real_only = client.get("/api/v1/attack/techniques?include_demo=false", headers=READER).json()
    assert any(t["technique_id"] == "T1566" for t in real_only)


def test_entity_detail_lists_linked_indicators_and_techniques(client):
    entities = client.get("/api/v1/entities?kind=malware", headers=READER).json()
    emotet = next(e for e in entities if e["name"] == "Emotet")
    detail = client.get(f"/api/v1/entities/{emotet['id']}", headers=READER).json()
    by_value = {i["value"]: i for i in detail["indicators"]}
    assert set(by_value) == {IP, "CVE-2024-3400"}  # the CVE is mentioned alongside Emotet too
    assert by_value[IP]["defanged_value"] == "91[.]214[.]124[.]9"
    assert detail["mention_count"] == 2
    assert any(t["technique_id"] == "T1566" for t in detail["techniques"])
    assert client.get("/api/v1/entities/99999", headers=READER).status_code == 404


def test_observable_list_sorts_and_filters_by_confidence(client):
    items = client.get("/api/v1/observables?sort=confidence", headers=READER).json()["items"]
    scores = [i["confidence"] for i in items]
    assert scores == sorted(scores, reverse=True)
    top = scores[0]
    hi = client.get(f"/api/v1/observables?min_confidence={top}", headers=READER).json()
    assert hi["total"] >= 1 and all(i["confidence"] >= top for i in hi["items"])
    assert client.get("/api/v1/observables?sort=bogus", headers=READER).status_code == 422


def test_grades_can_be_read_and_only_admin_can_change_them(client, scored):
    grades = client.get("/api/v1/source-grades", headers=READER).json()
    feed_a = next(g for g in grades if g["source_name"] == "Feed A")
    assert feed_a["grade"] == "A" and feed_a["origin"] == "derived from base_reliability"
    url = f"/api/v1/sources/{feed_a['source_id']}/grade"
    assert client.put(url, json={"grade": "E"}, headers=READER).status_code == 403
    assert client.put(url, json={"grade": "Z"}, headers=ADMIN).status_code == 422
    changed = client.put(url, json={"grade": "E"}, headers=ADMIN).json()
    assert changed["grade"] == "E" and changed["origin"] == "set by operator"
    assert client.put(url, json={"grade": None}, headers=ADMIN).json()["grade"] == "A"
    assert (
        client.put("/api/v1/sources/9999/grade", json={"grade": "A"}, headers=ADMIN).status_code
        == 404
    )


def test_unknown_observable_is_404_everywhere(client):
    for suffix in ("score", "links", "attack"):
        assert client.get(f"/api/v1/observables/99999/{suffix}", headers=READER).status_code == 404


def test_stix_has_confidence_relationships_and_attack_patterns(scored):
    with scored() as session:
        raw = build_bundle(session)
    bundle = stix2.parse(json.dumps(raw), allow_custom=True)
    objects = list(bundle.objects)
    indicator = next(o for o in objects if o["type"] == "indicator" and IP in o["pattern"])
    assert 0 < indicator["confidence"] <= 100
    relationships = [o for o in objects if o["type"] == "relationship"]
    malware = next(o for o in objects if o["type"] == "malware")
    assert any(
        r["source_ref"] == indicator["id"]
        and r["target_ref"] == malware["id"]
        and r["relationship_type"] == "indicates"
        for r in relationships
    )
    assert any(r["relationship_type"] == "related-to" for r in relationships)  # indicator -> CVE
    patterns = [o for o in objects if o["type"] == "attack-pattern"]
    assert {p["external_references"][0]["external_id"] for p in patterns} >= {"T1566"}
    assert "203.0.113.77" not in json.dumps(raw)  # demo stays out by default


def test_demo_relationships_appear_only_when_asked(scored):
    with scored() as session:
        raw = build_bundle(session, include_demo=True)
    text = json.dumps(raw)
    assert "203.0.113.77" in text and "DEMO DATA" in text


def test_pipeline_run_queues_the_scoring_task_too(client, monkeypatch):
    class Task:
        def __init__(self, name):
            self.name = name

        def delay(self):
            return type("R", (), {"id": self.name})()

    import backend.scheduler.pipeline_jobs as jobs

    monkeypatch.setattr(jobs, "extract_pending_task", Task("x"))
    monkeypatch.setattr(jobs, "enrich_pending_task", Task("e"))
    monkeypatch.setattr(jobs, "score_pending_task", Task("s"))
    body = client.post("/api/v1/pipeline/run", headers=ADMIN).json()
    assert body["task_ids"] == ["x", "e", "s"]
