import json
from datetime import UTC

import pytest
import stix2
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.database.models import Observable
from backend.main import create_app
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.stix.exporter import STIX_MEDIA_TYPE, build_bundle, escape_pattern, indicator_pattern
from backend.tests.pipeline_helpers import ingest, text_item

READER = {"X-API-Key": "test-read-key"}
ADMIN = {"X-API-Key": "test-admin-key"}
TEXT = (
    "Fancy Bear used Emotet. C2 hxxps://bad-c2[.]xyz/a and 91.214.124.9, CVE-2024-3400, "
    "sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824, "
    "mail ops@bad-mail.xyz wallet 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
)


@pytest.fixture
def seeded(factory, make_source):
    real = make_source(source_name="Real feed")
    other = make_source(source_name="Other feed")
    demo = make_source(source_name="SYNTHETIC demo", is_demo=True)
    ingest(factory, real, text_item("1", "Real report", TEXT, published="2026-12-01T00:00:00Z"))
    ingest(factory, other, text_item("2", "Second look", "again 91.214.124.9"))
    ingest(factory, demo, text_item("3", "Demo report", "demo-only 198.51.100.23 and LockBit"))
    with factory() as session:
        extract_pending(session, load_lists())
        session.commit()
    return factory


@pytest.fixture
def client(settings, engine, seeded):
    with TestClient(create_app(settings, engine, seed=False)) as client:
        yield client


# ---- STIX ------------------------------------------------------------------------------


def test_bundle_parses_with_the_stix2_library_and_has_every_object_type(seeded):
    with seeded() as session:
        raw = build_bundle(session)
    bundle = stix2.parse(json.dumps(raw), allow_custom=True)
    kinds = {o["type"] for o in bundle.objects}
    assert {"identity", "indicator", "vulnerability", "report", "malware", "threat-actor"} <= kinds
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '91.214.124.9']" in patterns
    assert (
        "[file:hashes.'SHA-256' = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824']"
        in patterns
    )
    assert "[email-addr:value = 'ops@bad-mail.xyz']" in patterns
    assert "[url:value = 'https://bad-c2.xyz/a']" in patterns
    report = next(o for o in bundle.objects if o["type"] == "report")
    assert report["object_refs"] and set(report["object_refs"]) <= {o["id"] for o in bundle.objects}


def test_demo_data_is_excluded_by_default_and_labelled_when_included(seeded):
    with seeded() as session:
        without = json.dumps(build_bundle(session))
        with_demo = build_bundle(session, include_demo=True)
    assert "198.51.100.23" not in without and "DEMO DATA" not in without
    demo_objects = [o for o in with_demo["objects"] if "DEMO DATA" in o.get("name", "")]
    assert demo_objects and all(
        o["labels"] == ["demo-data"] and o["x_beacon_tower_demo"] for o in demo_objects
    )
    assert any("198.51.100.23" in o.get("pattern", "") for o in demo_objects)


def test_ids_are_stable_between_exports(seeded):
    with seeded() as session:
        first, second = build_bundle(session), build_bundle(session)
    ids = lambda b: sorted(o["id"] for o in b["objects"])  # noqa: E731
    assert ids(first) == ids(second)
    assert len(set(ids(first))) == len(ids(first))


def test_type_filter_since_and_limit(seeded):
    with seeded() as session:
        only_ips = build_bundle(session, types={"ipv4"})
        types = {o["type"] for o in only_ips["objects"]}
        assert {"identity", "indicator", "report"} <= types and "vulnerability" not in types
        assert all(
            o["pattern"].startswith("[ipv4-addr")
            for o in only_ips["objects"]
            if o["type"] == "indicator"
        )
        assert len(build_bundle(session, limit=1)["objects"]) < len(
            build_bundle(session)["objects"]
        )
        from datetime import datetime

        assert (
            build_bundle(session, since=datetime(2100, 1, 1, tzinfo=UTC))["objects"][0]["type"]
            == "identity"
        )


def test_enrichment_is_carried_as_custom_properties(seeded):
    from backend.database.models import Enrichment
    from backend.utils import utcnow

    with seeded() as session:
        obs = session.scalar(select(Observable).where(Observable.value == "CVE-2024-3400"))
        session.add(
            Enrichment(
                observable_id=obs.id,
                provider="epss",
                status="ok",
                data={"epss": 0.9},
                fetched_at=utcnow(),
                expires_at=utcnow(),
            )
        )
        session.commit()
        vuln = next(o for o in build_bundle(session)["objects"] if o["type"] == "vulnerability")
    assert vuln["x_beacon_tower_epss"] == {"epss": 0.9}
    assert vuln["external_references"][0]["external_id"] == "CVE-2024-3400"


def test_pattern_escaping_and_unknown_types():
    assert escape_pattern("a'b\\c") == "a\\'b\\\\c"
    assert indicator_pattern("nonsense", "x") is None


# ---- API -------------------------------------------------------------------------------


def test_observables_need_a_key(client):
    for path in (
        "/api/v1/observables",
        "/api/v1/observables/1",
        "/api/v1/entities",
        "/api/v1/stix/bundle",
        "/api/v1/enrichment/providers",
    ):
        assert client.get(path).status_code == 401
    assert client.post("/api/v1/pipeline/run", headers=READER).status_code == 403


def test_list_and_filter_observables(client):
    body = client.get("/api/v1/observables", headers=READER).json()
    assert body["total"] >= 6
    ip = next(i for i in body["items"] if i["value"] == "91.214.124.9")
    assert ip["source_count"] == 2 and ip["sources"] == ["Other feed", "Real feed"]
    assert ip["defanged_value"] == "91[.]214[.]124[.]9" and ip["is_demo"] is False
    demo = next(i for i in body["items"] if i["value"] == "198.51.100.23")
    assert demo["is_demo"] is True and demo["label"] == "DEMO DATA"
    assert client.get("/api/v1/observables?type=cve", headers=READER).json()["total"] == 1
    assert client.get("/api/v1/observables?min_sources=2", headers=READER).json()["total"] == 1
    assert all(
        not i["is_demo"]
        for i in client.get("/api/v1/observables?include_demo=false", headers=READER).json()[
            "items"
        ]
    )
    assert client.get("/api/v1/observables?q=BAD-C2", headers=READER).json()["total"] >= 1
    assert client.get("/api/v1/observables?type=bogus", headers=READER).status_code == 422
    assert client.get("/api/v1/observables?limit=1000", headers=READER).status_code == 422


def test_observable_detail_has_evidence(client):
    items = client.get("/api/v1/observables?q=91.214", headers=READER).json()["items"]
    detail = client.get(f"/api/v1/observables/{items[0]['id']}", headers=READER).json()
    assert {s["source_name"] for s in detail["sightings"]} == {"Real feed", "Other feed"}
    assert all("91.214.124.9" in s["snippet"] for s in detail["sightings"])
    assert client.get("/api/v1/observables/999999", headers=READER).status_code == 404


def test_entities_and_providers_endpoints(client):
    entities = client.get("/api/v1/entities", headers=READER).json()
    assert {(e["kind"], e["name"]) for e in entities} == {
        ("threat-actor", "APT28"),
        ("malware", "Emotet"),
        ("malware", "LockBit"),
    }
    assert next(e for e in entities if e["name"] == "LockBit")["is_demo"] is True
    assert client.get("/api/v1/entities?kind=malware", headers=READER).json()
    providers = client.get("/api/v1/enrichment/providers", headers=READER).json()
    assert {p["provider"] for p in providers} >= {"kev", "epss", "virustotal"}


def test_stix_endpoint(client):
    response = client.get("/api/v1/stix/bundle?type=ipv4&type=cve", headers=READER)
    assert response.headers["content-type"].startswith(STIX_MEDIA_TYPE.split(";")[0])
    assert response.json()["type"] == "bundle"
    assert "198.51.100.23" not in response.text
    assert (
        "198.51.100.23" in client.get("/api/v1/stix/bundle?include_demo=true", headers=READER).text
    )


def test_records_and_sources_carry_the_demo_flag(client):
    records = client.get("/api/v1/records", headers=READER).json()["items"]
    assert {r["title"]: r["is_demo"] for r in records}["Demo report"] is True
    sources = client.get("/api/v1/sources", headers=READER).json()
    assert {s["source_name"]: s["is_demo"] for s in sources}["SYNTHETIC demo"] is True


def test_pipeline_run_reports_unavailable_broker(client, monkeypatch):
    import backend.scheduler.pipeline_jobs as jobs

    def boom(*a, **k):
        raise ConnectionError("no broker")

    monkeypatch.setattr(jobs.extract_pending_task, "delay", boom)
    assert client.post("/api/v1/pipeline/run", headers=ADMIN).status_code == 503
