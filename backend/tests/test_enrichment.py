import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from backend.database.models import Enrichment, Observable
from backend.enrichment.providers import PROVIDERS, VirusTotalProvider, provider_report
from backend.enrichment.runner import enrich_pending
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.tests.helpers import Router, public_resolver
from backend.tests.pipeline_helpers import ingest, text_item

TEXT = (
    "Report: 91.214.124.9 and bad-c2.xyz and CVE-2024-3400 "
    "and 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 "
    "and https://bad-c2.xyz/x"
)


@pytest.fixture
def loaded(factory, make_source):
    source = make_source(source_name="A")
    ingest(factory, source, text_item("1", "Report", TEXT))
    # The same CVE from a KEV source, so the "is it exploited" lookup has something to find.
    known = make_source("cisa_kev", source_name="KEV")
    ingest(factory, known, text_item("2", "KEV entry", "CVE-2024-3400"))
    with factory() as session:
        extract_pending(session, load_lists())
        session.commit()
    return factory


def keyed(settings, **extra):
    return settings.model_copy(
        update={
            "enrich_external": True,
            "cred_virustotal_api_key": SecretStr("vt-synthetic-key"),
            "cred_abuseipdb_api_key": SecretStr("abuse-synthetic-key"),
            **extra,
        }
    )


def rows(factory):
    with factory() as session:
        return {
            (session.get(Observable, e.observable_id).value, e.provider): e
            for e in session.scalars(select(Enrichment))
        }


def test_everything_that_leaves_the_machine_is_off_by_default(settings):
    report = {p["provider"]: p for p in provider_report(settings)}
    assert report["kev"]["enabled"] and not report["kev"]["sends_data_off_machine"]
    for name in ("epss", "nvd", "abuseipdb", "virustotal", "whois_age"):
        assert not report[name]["enabled"] and report[name]["sends_data_off_machine"]
    assert "NW_ENRICH_EXTERNAL" in report["epss"]["skipped_because"]
    assert "geoip" in report and "GeoLite2" in report["geoip"]["skipped_because"]


def test_keyed_providers_skip_cleanly_without_a_key(settings):
    on = settings.model_copy(update={"enrich_external": True})
    report = {p["provider"]: p for p in provider_report(on)}
    assert report["epss"]["enabled"] and report["whois_age"]["enabled"]
    assert "NW_CRED_VIRUSTOTAL_API_KEY" in report["virustotal"]["skipped_because"]
    assert "NW_CRED_ABUSEIPDB_API_KEY" in report["abuseipdb"]["skipped_because"]
    # the report never contains a key
    assert "synthetic" not in str(provider_report(keyed(settings)))


def test_no_network_call_when_external_lookups_are_off(loaded, settings, coordinator):
    router = Router({})
    stats = enrich_pending(
        loaded, settings, coordinator, transport=router.transport, resolver=public_resolver
    )
    assert router.requests == []
    assert "epss" in stats.skipped_providers
    assert {p for _, p in rows(loaded)} <= {"kev"}


def test_all_providers_store_sanitised_results(loaded, settings, coordinator):
    router = Router(
        {
            "api.first.org": {
                "body": {
                    "data": [
                        {
                            "cve": "CVE-2024-3400",
                            "epss": "0.97",
                            "percentile": "0.999",
                            "date": "2026-12-01",
                        }
                    ]
                }
            },
            "services.nvd.nist.gov": {
                "body": {
                    "vulnerabilities": [
                        {
                            "cve": {
                                "published": "2024-04-12T08:15:00",
                                "descriptions": [
                                    {
                                        "lang": "en",
                                        "value": "Command injection <script>alert(1)</script>\x00",
                                    }
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 10.0,
                                                "baseSeverity": "CRITICAL",
                                                "vectorString": "CVSS:3.1/AV:N",
                                            }
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                }
            },
            "api.abuseipdb.com": {
                "body": {
                    "data": {
                        "abuseConfidenceScore": 88,
                        "totalReports": 12,
                        "numDistinctUsers": 5,
                        "countryCode": "NL",
                        "isp": "ExampleNet",
                        "usageType": "Hosting",
                        "lastReportedAt": "2026-12-20T00:00:00+00:00",
                    }
                }
            },
            "virustotal.com": {
                "body": {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 7,
                                "suspicious": 1,
                                "harmless": 60,
                                "undetected": 10,
                            },
                            "reputation": -12,
                        }
                    }
                }
            },
            "rdap.org": {
                "body": {
                    "events": [{"eventAction": "registration", "eventDate": "2026-12-10T00:00:00Z"}]
                },
                "content_type": "application/rdap+json",
            },
        }
    )
    stats = enrich_pending(
        loaded, keyed(settings), coordinator, transport=router.transport, resolver=public_resolver
    )
    got = rows(loaded)
    assert got[("CVE-2024-3400", "epss")].data["epss"] == 0.97
    nvd = got[("CVE-2024-3400", "nvd")].data
    assert nvd["cvss_score"] == 10.0 and nvd["cvss_severity"] == "CRITICAL"
    assert "\x00" not in nvd["description"]  # control characters are stripped
    assert got[("91.214.124.9", "abuseipdb")].data["abuse_confidence"] == 88
    assert got[("91.214.124.9", "virustotal")].data["malicious"] == 7
    assert got[("bad-c2.xyz", "whois_age")].data["newly_registered"] is True
    assert (
        got[("CVE-2024-3400", "kev")].data["in_kev"] is True
    )  # the fixture source is a KEV source
    assert stats.errors == 0 and stats.found >= 6
    # secrets travel only in headers to the provider's own host
    abuse = next(r for r in router.requests if "abuseipdb" in str(r.url))
    assert abuse.headers["Key"] == "abuse-synthetic-key"
    assert "abuse-synthetic-key" not in str(abuse.url)
    vt_urls = [str(r.url) for r in router.requests if "virustotal" in str(r.url)]
    assert any("/ip_addresses/91.214.124.9" in u for u in vt_urls)
    assert any("/files/2cf24dba" in u for u in vt_urls)
    assert any("/urls/" in u for u in vt_urls)


def test_fresh_results_are_not_requested_again(loaded, settings, coordinator):
    router = Router({"api.first.org": {"body": {"data": []}}})
    cfg = settings.model_copy(update={"enrich_external": True})
    enrich_pending(loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver)
    first = len(router.requests)
    enrich_pending(loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver)
    assert len(router.requests) == first


def test_not_found_is_recorded(loaded, settings, coordinator):
    router = Router({"virustotal.com": {"status": 404, "body": "{}"}})
    enrich_pending(
        loaded, keyed(settings), coordinator, transport=router.transport, resolver=public_resolver
    )
    assert rows(loaded)[("91.214.124.9", "virustotal")].status == "not_found"


def test_429_pauses_the_provider_and_honours_retry_after(loaded, settings, coordinator):
    router = Router(
        {
            "virustotal.com": {
                "status": 429,
                "body": "slow down",
                "content_type": "text/plain",
                "headers": {"retry-after": "120"},
            }
        }
    )
    stats = enrich_pending(
        loaded, keyed(settings), coordinator, transport=router.transport, resolver=public_resolver
    )
    assert "virustotal" in stats.paused_providers
    assert coordinator.cooldown_remaining("enrich:virustotal") > 100
    calls = len([r for r in router.requests if "virustotal" in str(r.url)])
    again = enrich_pending(
        loaded, keyed(settings), coordinator, transport=router.transport, resolver=public_resolver
    )
    assert len([r for r in router.requests if "virustotal" in str(r.url)]) == calls  # still paused
    assert "virustotal" in again.paused_providers


def test_rejected_key_stops_the_provider_and_stores_a_redacted_error(loaded, settings, coordinator):
    router = Router(
        {
            "api.abuseipdb.com": {
                "status": 401,
                "body": "bad key abuse-synthetic-key",
                "content_type": "text/plain",
            }
        }
    )
    stats = enrich_pending(
        loaded, keyed(settings), coordinator, transport=router.transport, resolver=public_resolver
    )
    assert "abuseipdb" in stats.paused_providers and stats.errors == 1
    error = rows(loaded)[("91.214.124.9", "abuseipdb")]
    assert error.status == "error" and "abuse-synthetic-key" not in (error.error or "")
    assert error.data == {"attempts": 1}


def test_failed_lookups_back_off_exponentially(loaded, settings, coordinator):
    router = Router(
        {"api.first.org": {"status": 503, "body": "down", "content_type": "text/plain"}}
    )
    cfg = settings.model_copy(update={"enrich_external": True})
    enrich_pending(loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver)
    first = rows(loaded)[("CVE-2024-3400", "epss")]
    assert first.data["attempts"] == 1
    assert 14 * 60 < (first.expires_at - first.fetched_at).total_seconds() < 16 * 60
    with loaded() as session:  # let it expire, then fail again
        row = session.scalar(select(Enrichment).where(Enrichment.provider == "epss"))
        row.expires_at = row.fetched_at
        session.commit()
    enrich_pending(loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver)
    second = rows(loaded)[("CVE-2024-3400", "epss")]
    assert second.data["attempts"] == 2
    assert 29 * 60 < (second.expires_at - second.fetched_at).total_seconds() < 31 * 60


def test_malformed_provider_output_is_an_error_not_a_crash(loaded, settings, coordinator):
    router = Router({"api.first.org": {"body": "{not json"}})
    cfg = settings.model_copy(update={"enrich_external": True})
    stats = enrich_pending(
        loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver
    )
    assert stats.errors == 1
    assert rows(loaded)[("CVE-2024-3400", "epss")].status == "error"


def test_providers_cannot_reach_hosts_outside_their_own_list(loaded, settings, coordinator):
    router = Router(
        {
            "api.first.org": lambda request: httpx.Response(
                302, headers={"location": "https://evil.example.net/steal"}
            )
        }
    )
    cfg = settings.model_copy(update={"enrich_external": True})
    stats = enrich_pending(
        loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver
    )
    assert all("evil.example.net" not in str(r.url) for r in router.requests)
    assert stats.errors >= 1


def test_geoip_reads_local_databases_only(loaded, settings, coordinator, monkeypatch, tmp_path):
    import backend.enrichment.providers as providers

    db = tmp_path / "city.mmdb"
    db.write_bytes(b"x")

    class FakeReader:
        def __init__(self, *_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def get(self, ip):
            return {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}}}

    import maxminddb

    monkeypatch.setattr(maxminddb, "open_database", FakeReader)
    router = Router({})
    cfg = settings.model_copy(update={"geoip_city_db": str(db)})
    enrich_pending(loaded, cfg, coordinator, transport=router.transport, resolver=public_resolver)
    assert rows(loaded)[("91.214.124.9", "geoip")].data["country_code"] == "NL"
    assert router.requests == []
    assert any(isinstance(p, providers.GeoIpProvider) for p in PROVIDERS)


def test_kev_flag_uses_real_kev_sources_but_never_demo_ones(
    factory, make_source, settings, coordinator
):
    kev_source = make_source(source_name="KEV", source_type="cisa_kev")
    demo = make_source(source_name="SYNTHETIC kev", source_type="cisa_kev", is_demo=True)
    ingest(factory, kev_source, text_item("1", "KEV entry", "CVE-2024-3400 is exploited"))
    ingest(factory, demo, text_item("2", "Demo entry", "CVE-2021-44228 demo only"))
    with factory() as session:
        extract_pending(session, load_lists())
        session.commit()
    enrich_pending(
        factory, settings, coordinator, transport=Router({}).transport, resolver=public_resolver
    )
    got = rows(factory)
    assert got[("CVE-2024-3400", "kev")].data["in_kev"] is True
    assert got[("CVE-2021-44228", "kev")].data["in_kev"] is False


def test_virustotal_url_ids_are_unpadded_base64():
    path = VirusTotalProvider.path("url", "https://bad-c2.xyz/x")
    assert path.startswith("urls/") and "=" not in path
