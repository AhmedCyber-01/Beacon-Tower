"""Every integration against synthetic responses shaped like the real APIs."""

import pytest
from sqlalchemy import select

from backend.database.models import IntelligenceRecord, RawDocument, Source
from backend.tests.helpers import Router, kev, rss


def stored(factory):
    with factory() as session:
        return list(session.scalars(select(IntelligenceRecord)))


def source_row(factory, source_id):
    with factory() as session:
        return session.get(Source, source_id)


def test_kev(factory, make_source, run):
    source = make_source("cisa_kev")
    router = Router(
        {
            "kev.json": [
                dict(body=kev("CVE-2026-0001", "CVE-2026-0002"), headers={"etag": '"v1"'}),
                dict(status=304),
            ]
        }
    )
    assert run(source, router).status == "success"
    assert run(source, router).status == "success"
    assert router.requests[1].headers["if-none-match"] == '"v1"'
    rows = stored(factory)
    assert len(rows) == 2 and all(r.content_type == "json" for r in rows)
    assert "cve-2026-0001" in {t for r in rows for t in r.tags}


def test_kev_invalid_entry_is_partial(factory, make_source, run):
    payload = kev("CVE-2026-0001")
    payload["vulnerabilities"].append({"cveID": "not-a-cve"})
    outcome = run(make_source("cisa_kev"), Router({"kev.json": dict(body=payload)}))
    assert outcome.status == "partial" and len(stored(factory)) == 1


def csaf_doc(identifier):
    return {
        "document": {
            "title": f"Synthetic advisory {identifier}",
            "tracking": {"id": identifier, "current_release_date": "2026-01-02T00:00:00Z"},
            "notes": [{"title": "Risk evaluation", "text": f"Risk for {identifier}"}],
            "references": [
                {"summary": "Advisory - Web Version", "url": f"https://www.cisa.gov/{identifier}"}
            ],
        },
        "product_tree": {"branches": [{"category": "vendor", "name": "ExampleVendor"}]},
        "vulnerabilities": [{"cve": "CVE-2026-0003"}],
    }


def test_csaf_incremental_and_resume_after_failure(factory, make_source, run):
    source = make_source(
        "cisa_csaf",
        "https://feeds.example.org/white/changes.csv",
        options={"initial_limit": 2, "max_per_run": 10},
    )
    index = (
        '"2026/icsa-26-001-01.json","2026-01-01T00:00:00Z"\n'
        '"2026/icsa-26-002-01.json","2026-01-02T00:00:00Z"\n'
        '"2026/icsa-26-003-01.json","2026-01-03T00:00:00Z"\n'
        '"../../etc/passwd","2027-01-01T00:00:00Z"\n'
    )
    router = Router(
        {
            "changes.csv": dict(body=index, content_type="text/plain"),
            "002-01.json": dict(body=csaf_doc("ICSA-26-002-01")),
            "003-01.json": [dict(status=503), dict(body=csaf_doc("ICSA-26-003-01"))],
        }
    )
    first = run(source, router)
    assert (first.status, first.retryable) == ("partial", True)
    assert source_row(factory, source).cursor["path"] == "2026/icsa-26-002-01.json"
    second = run(source, router)
    assert second.status == "success"
    assert {r.external_id for r in stored(factory)} == {"ICSA-26-002-01", "ICSA-26-003-01"}
    assert not any("passwd" in str(r.url) for r in router.requests)


def test_rss(factory, make_source, run):
    source = make_source("rss", "https://feeds.example.org/feed.xml", options={"tags": ["t1"]})
    body = rss(("g1", "First", "Body one"), ("g2", "Second", "Body two"))
    run(source, Router({"feed.xml": dict(body=body, content_type="application/rss+xml")}))
    assert {r.title for r in stored(factory)} == {"First", "Second"}
    assert all("t1" in r.tags for r in stored(factory))


def test_urlhaus(factory, make_source, run):
    source = make_source("urlhaus", "https://urlhaus-api.abuse.ch/v1")
    router = Router(
        {
            "urls/recent": dict(
                body={
                    "query_status": "ok",
                    "urls": [
                        {
                            "id": "1",
                            "url": "http://malware.invalid/payload.exe",
                            "host": "malware.invalid",
                            "url_status": "online",
                            "threat": "malware_download",
                            "tags": ["synthetic"],
                            "date_added": "2026-01-05 10:00:00 UTC",
                            "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                        }
                    ],
                }
            )
        }
    )
    assert run(source, router).status == "success"
    assert router.requests[0].headers["auth-key"] == "synthetic-urlhaus-key"
    assert len(router.requests) == 1  # the malicious URL itself is never requested
    record = stored(factory)[0]
    assert "hxxp://malware[.]invalid" in record.content
    assert "http://malware.invalid" not in record.content + record.title + record.description


@pytest.mark.parametrize(
    "status,expected",
    [("unknown_auth_key", "authentication_failed"), ("surprise", "malformed_response")],
)
def test_urlhaus_bad_status(factory, make_source, run, status, expected):
    source = make_source("urlhaus", "https://urlhaus-api.abuse.ch/v1")
    run(source, Router({"urls/recent": dict(body={"query_status": status})}))
    assert source_row(factory, source).last_error_type == expected


def pulse(n):
    return {
        "id": f"p{n}",
        "name": f"Synthetic pulse {n}",
        "description": "d",
        "modified": "2026-01-05T00:00:00",
        "tags": ["x"],
        "indicators": [{"type": "domain", "indicator": "bad.invalid"}],
    }


def test_otx_pagination_resumes(factory, make_source, run):
    source = make_source("otx", "https://otx.alienvault.com/api/v1", options={"max_pages": 1})
    router = Router(
        {
            "page=1": dict(body={"results": [pulse(1)], "next": "https://evil.invalid/next"}),
            "page=2": dict(body={"results": [pulse(2)], "next": None}),
        }
    )
    run(source, router)
    cursor = source_row(factory, source).cursor
    assert cursor["page"] == 2
    run(source, router)
    assert source_row(factory, source).cursor == {"since": cursor["window_start"]}
    assert len(stored(factory)) == 2
    assert all(r.url.host == "otx.alienvault.com" for r in router.requests)
    assert router.requests[0].headers["x-otx-api-key"] == "synthetic-otx-key"
    assert "bad[.]invalid" in stored(factory)[0].content


def test_misp_excludes_restricted_events_and_attachments(factory, make_source, run):
    events = [
        {
            "Event": {
                "uuid": "u1",
                "info": "Shareable",
                "publish_timestamp": "1767607200",
                "Tag": [{"name": "tlp:green"}],
                "Attribute": [
                    {"type": "attachment", "value": "a.bin", "data": "QkFE"},
                    {"type": "ip-dst", "value": "203.0.113.9"},
                ],
            }
        },
        {"Event": {"uuid": "u2", "info": "Secret", "Tag": [{"name": "TLP:RED"}]}},
    ]
    source = make_source("misp", "https://misp.example.org")
    router = Router({"restSearch": dict(body={"response": events})})
    assert run(source, router).status == "success"
    request = router.requests[0]
    assert request.method == "POST" and request.headers["authorization"] == "synthetic-misp-key"
    rows = stored(factory)
    assert [r.title for r in rows] == ["Shareable"]
    assert "203[.]0[.]113[.]9" in rows[0].content
    with factory() as session:
        assert all(b"QkFE" not in d.raw_body for d in session.scalars(select(RawDocument)))


def post(update_id, chat, message_id, text, kind="channel_post"):
    return {
        "update_id": update_id,
        kind: {
            "message_id": message_id,
            "date": 1767607200,
            "text": text,
            "chat": {"id": -100 if chat == "allowed" else -200, "username": chat},
        },
    }


def test_telegram_only_authorised_chats_and_offset(factory, make_source, run):
    source = make_source(
        "telegram_bot", "https://api.telegram.org", options={"allowed_chats": ["@allowed"]}
    )
    router = Router(
        {
            "getUpdates": [
                dict(
                    body={
                        "ok": True,
                        "result": [
                            post(5, "allowed", 1, "Original"),
                            post(6, "stranger", 1, "Ignore me"),
                            post(7, "allowed", 1, "Edited", "edited_channel_post"),
                            post(8, "allowed", 2, "   "),
                        ],
                    }
                ),
                dict(body={"ok": True, "result": []}),
            ]
        }
    )
    assert run(source, router).status == "success"
    assert [r.content for r in stored(factory)] == ["Edited"]
    run(source, router)
    assert "offset=9" in str(router.requests[1].url)


def test_telegram_token_never_stored_in_errors(factory, make_source, run):
    source = make_source(
        "telegram_bot", "https://api.telegram.org", options={"allowed_chats": ["x"]}
    )
    run(source, Router({"getUpdates": dict(status=401)}))
    row = source_row(factory, source)
    assert row.health == "blocked" and "SYNTHETIC" not in row.last_error_message


def test_credential_is_not_sent_to_unapproved_host(factory, make_source, run):
    source = make_source("otx", "https://feeds.example.org/api/v1")
    router = Router({"pulses": dict(body={"results": []})})
    run(source, router)
    assert router.requests == []
    assert source_row(factory, source).health == "misconfigured"


def test_missing_credential(factory, make_source, run, settings):
    source = make_source("urlhaus", "https://urlhaus-api.abuse.ch/v1")
    empty = settings.model_copy(
        update={"cred_urlhaus_auth_key": type(settings.cred_urlhaus_auth_key)("")}
    )
    outcome = run(source, Router({}), settings=empty)
    assert outcome.status == "failed" and not outcome.retryable


def test_ransomware_claims_are_labelled_unverified(factory, make_source, run):
    source = make_source(
        "ransomware_live",
        "https://api.ransomware.live/v2/recentvictims",
        options={"terms_reviewed": True},
    )
    router = Router(
        {
            "recentvictims": dict(
                body=[
                    {
                        "victim": "Example Synthetic Ltd",
                        "group": "testgroup",
                        "attackdate": "2026-01-05",
                        "url": "http://leaksite.invalid/x",
                        "claim_url": "http://leaksite.invalid/x",
                    }
                ]
            )
        }
    )
    run(source, router)
    record = stored(factory)[0]
    assert record.claim_status == "unverified" and "Unverified" in record.title
    assert "leaksite" not in record.content + record.source_url
    assert len(router.requests) == 1


def page_source(make_source, **options):
    return make_source(
        "web_page",
        "https://pages.example.org/advisory",
        options={"terms_reviewed": True, **options},
    )


def test_web_page_respects_robots(factory, make_source, run):
    source = page_source(make_source)
    router = Router(
        {"robots.txt": dict(body="User-agent: *\nDisallow: /advisory", content_type="text/plain")}
    )
    run(source, router)
    assert len(router.requests) == 1 and source_row(factory, source).health == "blocked"


@pytest.mark.parametrize(
    "robots",
    [dict(status=404), dict(body="User-agent: *\nDisallow: /private", content_type="text/plain")],
)
def test_web_page_collects_when_permitted(factory, make_source, run, robots):
    source = page_source(make_source)
    router = Router(
        {
            "robots.txt": robots,
            "/advisory": dict(
                body="<title>Notice</title><p>Synthetic page</p>", content_type="text/html"
            ),
        }
    )
    assert run(source, router).status == "success"
    assert stored(factory)[0].title == "Notice"


def test_web_page_server_error_on_robots_stops(factory, make_source, run):
    source = page_source(make_source)
    outcome = run(source, Router({"robots.txt": dict(status=500)}))
    assert outcome.retryable and stored(factory) == []
