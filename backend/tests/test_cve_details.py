"""One CVE page: official facts only, and an honest "couldn't check" when a source is down."""

import importlib
import json
import subprocess
import threading
from http.server import HTTPServer
from pathlib import Path

import httpx
import pytest

from backend import cve_details, public_site
from backend.errors import CollectionFault
from backend.tests.conftest import public_resolver
from backend.tests.helpers import Router, kev

CVE = "CVE-2024-3400"
KEV_FILE = "known_exploited_vulnerabilities.json"


def record(**cna):
    return {
        "cveMetadata": {"state": "PUBLISHED", "datePublished": "2024-04-12T07:00:00Z"},
        "containers": {
            "cna": {
                "title": "Title from the maker",
                "descriptions": [{"lang": "en", "value": "Text from the maker."}],
                **cna,
            }
        },
    }


def epss(**scores):
    rows = [{"cve": k.replace("_", "-"), "epss": v, "percentile": "0.9"} for k, v in scores.items()]
    return {"data": rows}


def look(routes, cve=CVE):
    router = Router(routes)
    found = cve_details.lookup(cve, transport=router.transport, resolver=public_resolver)
    return found, router


def everything(**cna):
    return {
        f"/2024/3xxx/{CVE}.json": dict(body=record(**cna)),
        KEV_FILE: dict(body=kev(CVE)),
        "api.first.org": dict(body=epss(CVE_2024_3400="0.94")),
    }


def test_facts_come_from_all_three_sources():
    listed = kev(CVE)
    listed["vulnerabilities"][0].update(
        knownRansomwareCampaignUse="Known",
        forensicTriage="Yes",
        requiredAction="Patch or discontinue use of the product.",
        notes="https://vendor.example/advisory ; https://nvd.nist.gov/vuln/detail/x",
    )
    metrics = [{"cvssV3_1": {"baseScore": 10, "baseSeverity": "CRITICAL"}}]
    found, _ = look(everything(metrics=metrics) | {KEV_FILE: dict(body=listed)})
    assert found["severity"] == {"score": 10, "label": "critical", "version": "3.1"}
    assert found["kev"] == {
        "listed": True,
        "added": "2026-01-15",
        "due": "2026-02-05",
        "ransomware": True,
        "check_for_break_in": True,
        "stop_using": True,
    }
    assert found["epss"]["epss"] == 0.94
    assert found["description"] == "Synthetic flaw for testing."
    assert found["links"][0]["url"] == "https://vendor.example/advisory"


@pytest.mark.parametrize(
    ("version", "affected", "fixed"),
    [
        ({"version": "9.0", "lessThan": "9.0.2"}, "9.0", "9.0.2"),
        ({"version": "0", "lessThan": "9.0.2"}, "Older versions", "9.0.2"),
        ({"version": "7.1", "lessThanOrEqual": "7.4"}, "7.1 to 7.4", ""),
        ({"version": "0", "lessThanOrEqual": "7.4"}, "Up to 7.4", ""),
        ({"version": "2.0", "lessThan": "core*"}, "2.0 and later", ""),
        ({"version": "0", "lessThanOrEqual": "*"}, "All versions", ""),
        ({"version": "5.2"}, "5.2", ""),
        ({"version": "n/a"}, "Not given", ""),
    ],
)
def test_version_ranges_never_invent_a_fix(version, affected, fixed):
    versions = [{"status": "affected", **version}, {"status": "unaffected", "version": "99"}]
    found, _ = look(everything(affected=[{"product": "App", "versions": versions}]))
    assert found["affected"] == [{"product": "App", "versions": affected, "fixed": fixed}]


def test_long_version_lists_are_cut_and_counted():
    versions = [{"status": "affected", "version": f"1.{n}"} for n in range(20)]
    versions.append({"status": "affected", "version": "abc123", "versionType": "git"})
    found, _ = look(everything(affected=[{"product": "App", "versions": versions}]))
    assert (len(found["affected"]), found["affected_more"]) == (12, 8)


def test_a_source_that_is_down_is_not_a_no():
    down = dict(status=503, body=b"", content_type="text/plain")
    found, _ = look(everything() | {KEV_FILE: down, "api.first.org": down})
    assert found["kev"] is None and found["epss"] is None
    assert found["name"] == "Title from the maker"
    found, _ = look(everything() | {KEV_FILE: dict(body=kev("CVE-2025-0001"))})
    assert found["kev"] == {"listed": False}


def test_unknown_withdrawn_and_unreachable_records():
    routes = everything()
    found, _ = look({k: v for k, v in routes.items() if CVE not in k})
    assert found is None
    gone = {"cveMetadata": {"state": "REJECTED"}, "containers": {"cna": {}}}
    found, _ = look(routes | {f"/2024/3xxx/{CVE}.json": dict(body=gone)})
    assert found["withdrawn"] is True
    with pytest.raises(CollectionFault):
        look(routes | {f"/2024/3xxx/{CVE}.json": dict(status=500, body=b"")})


def test_strange_shapes_and_unsafe_links_do_no_harm():
    odd = everything(
        affected=["x", {"product": None}, {"product": "App", "versions": "1"}],
        metrics={"cvssV3_1": 9},
        references=[
            {"url": "javascript:alert(1)", "tags": ["vendor-advisory"]},
            {"url": "http://plain.example/a", "tags": ["vendor-advisory"]},
            {"url": "https://exploit.example/poc", "tags": ["exploit"]},
        ],
    )
    found, _ = look(odd | {"api.first.org": dict(body={"data": [{"cve": CVE, "epss": "7"}, 3]})})
    assert found["affected"] == [] and found["severity"] is None and found["epss"] == {}
    assert {link["name"] for link in found["links"]} == {"CISA KEV", "CVE record", "NVD"}


@pytest.mark.parametrize(
    "bad", ["", "CVE-1-1", "cve-2024-3400", "CVE-2024-3400/../x", "CVE-٢٠٢٤-3400"]
)
def test_only_a_cve_number_is_accepted(bad):
    with pytest.raises(ValueError):
        cve_details.lookup(bad)


def test_epss_raises_scores_on_the_public_site_and_names_are_shown():
    routes = {KEV_FILE: dict(body=kev(CVE, "CVE-2025-0001"))}

    def build(extra):
        router = Router(routes | extra)
        data = public_site.build(transport=router.transport, resolver=public_resolver)
        return {o["value"]: o for o in data["observables"]["items"]}, router

    plain, _ = build({})
    scored, router = build({"api.first.org": dict(body=epss(CVE_2024_3400="1.0"))})
    assert scored[CVE]["confidence"] > plain[CVE]["confidence"]
    assert scored["CVE-2025-0001"]["confidence"] == plain["CVE-2025-0001"]["confidence"]
    assert scored[CVE]["name"] == f"Synthetic vulnerability {CVE}"
    assert sum("api.first.org" in str(r.url) for r in router.requests) == 1


@pytest.fixture
def site(monkeypatch):
    module = importlib.import_module("api.cve")
    server = HTTPServer(("127.0.0.1", 0), module.handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ask(query, answer=None):
        def lookup(_cve):
            if isinstance(answer, Exception):
                raise answer
            return answer

        monkeypatch.setattr(module, "lookup", lookup)
        return httpx.get(f"http://127.0.0.1:{server.server_port}/api/cve{query}", trust_env=False)

    yield ask
    server.shutdown()


def test_function_answers_and_caches(site):
    full = site(f"?id={CVE}", {"kev": {"listed": False}, "epss": {}})
    assert full.status_code == 200 and "s-maxage=3600" in full.headers["Cache-Control"]
    gap = site(f"?id={CVE}", {"kev": None, "epss": {}})
    assert "s-maxage=300" in gap.headers["Cache-Control"]
    assert site(f"?id={CVE}", None).status_code == 404
    broken = site(f"?id={CVE}", RuntimeError("secret detail"))
    assert broken.status_code == 503 and "secret" not in broken.text


@pytest.mark.parametrize("query", ["", "?id=", "?id=cve-2024-3400", f"?id={CVE}&x=1", "?id=../etc"])
def test_function_refuses_anything_else(site, query):
    assert site(query, {"kev": None, "epss": None}).status_code == 400


def test_public_page_only_offers_cves():
    script = Path("deploy/vercel/build.sh").read_text()
    change = script[script.index("sed -e") : script.index("> public/index.html")]
    html = subprocess.run(
        ["/bin/bash", "-c", change], capture_output=True, text=True, check=True
    ).stdout
    assert ">CVEs<" in html and "Find a CVE" in html
    assert "#/actors" not in html and "#/graph" not in html
    functions = json.loads(Path("vercel.json").read_text())["functions"]
    assert set(functions) == {"api/live.py", "api/cve.py"}
