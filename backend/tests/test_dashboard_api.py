# ruff: noqa: F401, F811
"""Module 6: the open, read-only routes the dashboard uses."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.scoring import decay, engine
from backend.tests.test_scoring_api import IP, client, ip_id, scored


def test_observables_need_no_key_and_flag_demo_rows(client):
    body = client.get("/dashboard-api/observables?limit=50").json()
    assert body["total"] >= 3
    demo = [o for o in body["items"] if o["value"] == "203.0.113.77"]
    assert demo and demo[0]["is_demo"] is True
    assert all("defanged_value" in o for o in body["items"])
    assert client.get("/dashboard-api/observables?limit=500").status_code == 422
    assert client.get("/dashboard-api/observables?type=bogus").status_code == 422


def test_summary_flags_demo_sources(client):
    sources = client.get("/dashboard-api/summary").json()["sources"]
    assert {source["is_demo"] for source in sources} == {True, False}


def test_observable_detail_bundles_score_links_and_attack(client, scored):
    body = client.get(f"/dashboard-api/observables/{ip_id(scored)}").json()
    assert body["score"]["score"] > 0
    assert {"malware", "cve"} <= {link["kind"] for link in body["links"]}
    assert isinstance(body["attack"], list) and body["sightings"]
    assert client.get("/dashboard-api/observables/999999").status_code == 404


def test_entities_and_their_pages(client):
    listed = client.get("/dashboard-api/entities").json()
    assert any(e["kind"] == "malware" for e in listed)
    first = client.get(f"/dashboard-api/entities/{listed[0]['id']}")
    assert first.status_code == 200 and "indicators" in first.json()
    assert client.get("/dashboard-api/entities?kind=nope").status_code == 422
    assert client.get("/dashboard-api/entities/999999").status_code == 404
    assert client.get("/dashboard-api/attack").status_code == 200


def test_graph_edges_point_at_existing_nodes(client):
    graph = client.get("/dashboard-api/graph").json()
    ids = {n["id"] for n in graph["nodes"]}
    assert graph["edges"], "the fixture has corroborated links"
    for edge in graph["edges"]:
        assert edge["source"] in ids and edge["target"] in ids
        assert edge["sources"] >= 2 and edge["expired"] is False
    ip_nodes = [n for n in graph["nodes"] if n["ref"] and n["label"] == IP.replace(".", "[.]")]
    assert ip_nodes, "indicators are defanged in the graph"
    one = client.get(f"/dashboard-api/graph?entity_id={graph['nodes'][0]['ref']}")
    assert one.status_code == 200
    assert client.get("/dashboard-api/graph?entity_id=999999").json() == {"nodes": [], "edges": []}


def test_new_routes_are_read_only_and_can_be_switched_off(settings, engine, client):
    assert client.post("/dashboard-api/graph").status_code == 405
    assert client.delete("/dashboard-api/entities/1").status_code == 405
    closed = settings.model_copy(update={"dashboard_open_read": False})
    with TestClient(create_app(closed, engine, seed=False)) as off:
        for path in ("observables", "entities", "attack", "graph", "observables/1"):
            assert off.get(f"/dashboard-api/{path}").status_code == 404


def test_dashboard_has_no_login_ui(client):
    html = client.get("/dashboard").text.lower()
    script = client.get("/static/app.js").text
    assert "api key" not in html and "password" not in html and "login" not in html
    assert "localstorage" not in script.lower() and "x-api-key" not in script.lower()
    assert "innerHTML" not in script and "eval(" not in script


def test_scoring_page_shows_the_numbers_the_engine_uses(client):
    script = client.get("/static/app.js").text
    for name, weight in engine.DEFAULT_WEIGHTS.items():
        assert f'["{name}", {round(weight * 100)}, ' in script
    assert f"up to {engine.KEV_BONUS + engine.EPSS_MAX_BONUS}" in script
    assert f"{engine.KEV_BONUS} points if CISA" in script
    assert f"up to {engine.EPSS_MAX_BONUS} for the chance" in script
    assert decay.DEFAULT_HALF_LIFE_DAYS["ipv4"] == 14 and "half in 14 days" in script
    assert decay.DEFAULT_HALF_LIFE_DAYS["sha256"] == 180 and "hash in 180 days" in script
    assert decay.DEFAULT_HALF_LIFE_DAYS["cve"] == 365 and "CVE in a year" in script
    assert decay.KEV_SLOWDOWN == 4 and "four times slower" in script
    assert engine.CORROBORATION[1] == 0.2 and "a fifth of these points" in script
