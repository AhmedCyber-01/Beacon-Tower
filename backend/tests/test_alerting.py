"""Module 5: matching, channels, dedup and throttling, retries. No real network."""

from __future__ import annotations

import json
import smtplib
from datetime import timedelta

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from backend.alerting.channels import (
    AlertMessage,
    DiscordChannel,
    EmailChannel,
    SlackChannel,
    SplunkChannel,
    TelegramChannel,
    build_channels,
    channel_report,
    chat_safe,
    render_text,
)
from backend.alerting.engine import deliver, evaluate, send_test
from backend.alerting.matching import find_matches, normalise_entry
from backend.database.models import (
    Alert,
    AlertDelivery,
    Observable,
    Watchlist,
    WatchlistEntry,
)
from backend.errors import ConfigurationError
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scoring.runner import score_pending
from backend.tests.helpers import public_resolver, reply
from backend.tests.pipeline_helpers import ingest, text_item
from backend.utils import utcnow

SLACK_URL = "https://hooks.slack.com/services/T000/B000/synthetic"
DISCORD_URL = "https://discord.com/api/webhooks/1/synthetic"


def message(**fields) -> AlertMessage:
    base = {
        "alert_id": 7, "watchlist": "crown jewels", "obs_type": "domain",
        "value": "evil[.]example", "raw_value": "evil.example", "confidence": 81,
        "reason": "domain example.com", "sources": 2, "first_seen": "2026-12-01T00:00:00",
        "last_seen": "2026-12-02T00:00:00", "is_demo": False,
    }  # fmt: skip
    return AlertMessage(**{**base, **fields})


@pytest.fixture
def world(factory, make_source, settings):
    """Two sources reporting indicators, scored. Returns the session factory."""
    a = make_source(source_name="Feed A", base_reliability=0.9)
    b = make_source(source_name="Feed B", base_reliability=0.8)
    demo = make_source(source_name="SYNTHETIC", is_demo=True)
    ingest(
        factory,
        a,
        text_item("1", "r1", "Emotet C2 hxxps://login[.]corp-example[.]com/x and 91.214.124.9"),
    )
    ingest(
        factory,
        b,
        text_item("2", "r2", "Another look: 91.214.124.9 is Emotet, mail ops@corp-example.com"),
    )
    ingest(factory, demo, text_item("3", "demo", "demo 203.0.113.77"))
    with factory() as session:
        extract_pending(session, load_lists(), 200)
        score_pending(session, settings, utcnow())
        session.commit()
    return factory


def watchlist(factory, *entries, channels=("slack",), min_confidence=0, name="wl") -> int:
    with factory() as session:
        w = Watchlist(name=name, channels=list(channels), min_confidence=min_confidence)
        for kind, value in entries:
            w.entries.append(WatchlistEntry(match_type=kind, value=normalise_entry(kind, value)))
        session.add(w)
        session.commit()
        return w.id


# ---- matching ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        ("domain", " Corp-Example.COM. ", "corp-example.com"),
        ("cidr", "91.214.124.77/24", "91.214.124.0/24"),
        ("value", "cve-2024-3400", "CVE-2024-3400".lower()),
        ("entity", "APT28", "APT28"),
    ],
)
def test_entries_are_normalised(kind, raw, expected):
    assert normalise_entry(kind, raw) == expected


@pytest.mark.parametrize(
    ("kind", "raw"),
    [("domain", "nodots"), ("domain", "a.com/path"), ("cidr", "not-an-ip"), ("bogus", "x"),
     ("value", "a\x00b"), ("value", "")],
)  # fmt: skip
def test_bad_entries_are_rejected(kind, raw):
    with pytest.raises(ValueError):
        normalise_entry(kind, raw)


def test_matching_value_domain_cidr_and_entity(world):
    with world() as session:
        w = Watchlist(name="all")
        w.entries = [
            WatchlistEntry(match_type="value", value="91.214.124.9"),
            WatchlistEntry(match_type="domain", value="corp-example.com"),
            WatchlistEntry(match_type="cidr", value="203.0.113.0/24"),
            WatchlistEntry(match_type="entity", value="Emotet"),
        ]
        session.add(w)
        session.flush()
        found = {m.observable.value: m.reason for m in find_matches(session, w)}
    assert found["91.214.124.9"] == "value 91.214.124.9"
    assert found["login.corp-example.com"].startswith("domain corp-example.com")
    assert found["ops@corp-example.com"] == "domain corp-example.com"
    assert found["203.0.113.77"] == "range 203.0.113.0/24"
    assert not any("notcorp" in v for v in found)


def test_a_domain_entry_does_not_match_a_lookalike(world):
    with world() as session:
        w = Watchlist(name="x")
        w.entries = [WatchlistEntry(match_type="domain", value="xample.com")]
        session.add(w)
        session.flush()
        assert find_matches(session, w) == []


# ---- channels ---------------------------------------------------------------------------


def test_chat_text_has_no_pings_links_or_markup():
    nasty = "@everyone <!channel> <@U123> `code` *bold* [x](http://evil) \x00"
    out = chat_safe(nasty)
    assert "@" not in out and "<" not in out and "`" not in out and "*" not in out
    assert "\x00" not in out


def test_rendered_alert_is_labelled_defanged_and_plain():
    text = render_text(message(is_demo=True, value="hxxps://evil[.]example/@everyone"))
    assert text.startswith("[DEMO DATA]")
    assert "hxxps://evil[.]example/" in text and "@" not in text
    assert "Do not open it" in text
    assert "not scored yet" in render_text(message(confidence=None))


def test_webhook_hosts_are_pinned():
    with pytest.raises(ConfigurationError):
        SlackChannel("https://evil.example/hook")
    with pytest.raises(ConfigurationError):
        DiscordChannel("http://discord.com/api/webhooks/1/x")


def sent_request(channel, msg, handler_status=200):
    import asyncio

    from backend.alerting.engine import _send
    from backend.config import Settings

    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return reply(
            handler_status, "ok" if handler_status == 200 else b"", content_type="text/plain"
        )

    asyncio.run(
        _send(channel, msg, Settings(_env_file=None), httpx.MockTransport(handler), public_resolver)
    )
    return seen


def test_slack_and_discord_payloads_cannot_ping_anyone():
    slack = sent_request(SlackChannel(SLACK_URL), message(reason="@here"))
    assert slack["body"]["mrkdwn"] is False and slack["body"]["unfurl_links"] is False
    assert "@here" not in slack["body"]["text"]
    discord = sent_request(DiscordChannel(DISCORD_URL), message(), handler_status=204)
    assert discord["body"]["allowed_mentions"] == {"parse": []}


def test_telegram_sends_plain_text_with_no_parse_mode():
    seen = sent_request(TelegramChannel("123:SYNTHETIC", "-100"), message())
    assert "/bot123:SYNTHETIC/sendMessage" in seen["url"]
    assert "parse_mode" not in seen["body"] and seen["body"]["disable_web_page_preview"] is True


def test_splunk_hec_carries_the_raw_value_and_the_token_header():
    channel = SplunkChannel(
        "http://splunk.local:8088/services/collector/event", "hec-token", "main"
    )
    import asyncio

    from backend.alerting.engine import _send
    from backend.config import Settings

    seen = {}

    def handler(request):
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return reply(200, {"text": "Success", "code": 0})

    asyncio.run(
        _send(
            channel,
            message(),
            Settings(_env_file=None),
            httpx.MockTransport(handler),
            public_resolver,
        )
    )
    assert seen["headers"]["authorization"] == "Splunk hec-token"
    assert seen["body"]["event"]["indicator"] == "evil.example"
    assert seen["body"]["index"] == "main" and seen["body"]["sourcetype"] == "beacon-tower:alert"
    assert channel.policy().http_hosts == {"splunk.local"}


class FakeSMTP:
    instances: list[FakeSMTP] = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.calls, self.sent = host, port, [], None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, mail):
        self.sent = mail


def test_email_uses_starttls_login_and_plain_text(settings, monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    s = settings.model_copy(update={
        "smtp_host": "mail.example.org", "smtp_from": "nw@example.org", "smtp_to": "a@example.org, b@example.org",
        "smtp_user": "nw", "cred_smtp_password": SecretStr("pw"),
    })  # fmt: skip
    channels, _ = build_channels(s)
    assert isinstance(channels["email"], EmailChannel)
    assert send_test(s, "email") == "ok"
    server = FakeSMTP.instances[0]
    assert server.calls == ["starttls", ("login", "nw", "pw")]
    assert server.sent.get_content_type() == "text/plain"
    assert "DEMO DATA" in server.sent["Subject"]
    assert server.sent["To"] == "a@example.org, b@example.org"


def test_build_channels_reports_missing_and_wrong_settings(settings):
    channels, problems = build_channels(settings)
    assert channels == {} and problems == {}
    s = settings.model_copy(update={
        "cred_slack_webhook_url": SecretStr("https://evil.example/x"),
        "smtp_host": "h", "smtp_from": "f@x.org", "smtp_to": "t@x.org", "smtp_security": "none",
        "splunk_hec_url": "ftp://x", "cred_splunk_hec_token": SecretStr("t"),
    })  # fmt: skip
    channels, problems = build_channels(s)
    assert channels == {} and set(problems) == {"slack", "email", "splunk"}
    report = {r["channel"]: r for r in channel_report(s)}
    assert report["slack"]["problem"] and not report["slack"]["configured"]
    assert "https://evil.example" not in json.dumps(report)


def test_send_test_reports_what_went_wrong(settings):
    assert "not configured" in send_test(settings, "slack")
    s = settings.model_copy(update={"cred_slack_webhook_url": SecretStr(SLACK_URL)})
    result = send_test(s, "slack", transport=httpx.MockTransport(lambda r: reply(500, {})),
                       resolver=public_resolver)  # fmt: skip
    assert "temporary_failure" in result and "synthetic" not in result
    ok = send_test(s, "slack", transport=httpx.MockTransport(lambda r: reply(200, "ok", content_type="text/plain")),
                   resolver=public_resolver)  # fmt: skip
    assert ok == "ok"


# ---- engine: dedup, renotify, throttle, retry -------------------------------------------


def slack_settings(settings, **extra):
    return settings.model_copy(update={"cred_slack_webhook_url": SecretStr(SLACK_URL), **extra})


def ok_handler(calls):
    def handler(request):
        calls.append(json.loads(request.content))
        return reply(200, "ok", content_type="text/plain")

    return handler


def test_an_indicator_alerts_once_however_often_it_matches(world, settings):
    watchlist(world, ("value", "91.214.124.9"))
    now = utcnow()
    with world() as session:
        assert evaluate(session, settings, now).new_alerts == 1
        session.commit()
        again = evaluate(session, settings, now + timedelta(minutes=5))
        assert (again.new_alerts, again.renotified) == (0, 0)
        assert len(list(session.scalars(select(Alert)))) == 1
        assert len(list(session.scalars(select(AlertDelivery)))) == 1


def test_low_confidence_matches_are_ignored(world, settings):
    watchlist(world, ("value", "91.214.124.9"), min_confidence=100)
    with world() as session:
        assert evaluate(session, settings, utcnow()).new_alerts == 0


def test_delivery_sends_a_defanged_message_and_marks_it(world, settings):
    watchlist(world, ("domain", "corp-example.com"))
    calls: list = []
    s = slack_settings(settings)
    transport = httpx.MockTransport(ok_handler(calls))
    now = utcnow()
    with world() as session:
        evaluate(session, s, now)
        stats = deliver(session, s, now, transport=transport, resolver=public_resolver)
        session.commit()
        assert stats.sent == 4 and len(calls) == 4  # two domains, a URL and an email
        assert all("[.]" in c["text"] for c in calls)
        rows = list(session.scalars(select(AlertDelivery)))
        assert {r.status for r in rows} == {"sent"} and all(r.sent_at for r in rows)
        assert session.scalars(select(Alert)).first().last_notified_at is not None


def test_renotify_needs_both_time_and_a_score_gain(world, settings):
    watchlist(world, ("value", "91.214.124.9"))
    s = slack_settings(settings)
    transport = httpx.MockTransport(ok_handler([]))
    now = utcnow()
    with world() as session:
        evaluate(session, s, now)
        deliver(session, s, now, transport=transport, resolver=public_resolver)
        session.commit()
        obs = session.scalars(select(Observable).where(Observable.value == "91.214.124.9")).one()
        later = now + timedelta(hours=s.alert_renotify_hours + 1)
        assert evaluate(session, s, later).renotified == 0  # time passed, score did not move
        obs.confidence = (obs.confidence or 0) + 20
        assert evaluate(session, s, now + timedelta(hours=1)).renotified == 0  # gain, but too soon
        assert evaluate(session, s, later).renotified == 1
        session.commit()
        assert len(list(session.scalars(select(AlertDelivery)))) == 2


def test_a_channel_over_its_hourly_cap_waits_instead_of_dropping(world, settings):
    watchlist(world, ("domain", "corp-example.com"))
    s = slack_settings(settings, alert_max_per_hour=1)
    calls: list = []
    transport = httpx.MockTransport(ok_handler(calls))
    now = utcnow()
    with world() as session:
        evaluate(session, s, now)
        stats = deliver(session, s, now, transport=transport, resolver=public_resolver)
        session.commit()
        assert (stats.sent, stats.throttled) == (1, 3) and len(calls) == 1
        waiting = session.scalars(
            select(AlertDelivery).where(AlertDelivery.status == "throttled")
        ).first()
        assert waiting.next_attempt_at > now
        # An hour later the cap has room again and the waiting one goes out.
        stats = deliver(
            session,
            s,
            now + timedelta(hours=1, minutes=11),
            transport=transport,
            resolver=public_resolver,
        )
        assert stats.sent == 1 and len(calls) == 2


def test_failures_back_off_then_give_up_and_hide_secrets(world, settings):
    watchlist(world, ("value", "91.214.124.9"))
    s = slack_settings(settings, alert_max_attempts=3)
    transport = httpx.MockTransport(lambda r: reply(500, {"detail": SLACK_URL}))
    now = utcnow()
    with world() as session:
        evaluate(session, s, now)
        first = deliver(session, s, now, transport=transport, resolver=public_resolver)
        row = session.scalars(select(AlertDelivery)).one()
        assert (first.failed, row.status, row.attempts) == (1, "failed", 1)
        assert row.next_attempt_at == now + timedelta(minutes=5)
        assert (
            deliver(
                session,
                s,
                now + timedelta(minutes=1),
                transport=transport,
                resolver=public_resolver,
            ).failed
            == 0
        )
        deliver(
            session, s, now + timedelta(minutes=6), transport=transport, resolver=public_resolver
        )
        assert row.next_attempt_at == now + timedelta(minutes=6) + timedelta(minutes=10)
        last = deliver(
            session, s, now + timedelta(minutes=30), transport=transport, resolver=public_resolver
        )
        assert (last.gave_up, row.status, row.attempts) == (1, "gave_up", 3)
        assert "synthetic" not in (row.error or "") and "hooks.slack.com/services" not in (
            row.error or ""
        )


def test_a_rate_limited_channel_waits_for_retry_after(world, settings):
    watchlist(world, ("value", "91.214.124.9"))
    s = slack_settings(settings)
    transport = httpx.MockTransport(lambda r: reply(429, {}, headers={"Retry-After": "120"}))
    now = utcnow()
    with world() as session:
        evaluate(session, s, now)
        stats = deliver(session, s, now, transport=transport, resolver=public_resolver)
        row = session.scalars(select(AlertDelivery)).one()
        assert stats.throttled == 1 and row.status == "throttled" and row.attempts == 0
        assert row.next_attempt_at == now + timedelta(seconds=120)


def test_a_channel_that_is_not_configured_is_marked_not_retried(world, settings):
    watchlist(world, ("value", "91.214.124.9"), channels=("discord",))
    now = utcnow()
    with world() as session:
        evaluate(session, settings, now)
        stats = deliver(session, settings, now)
        row = session.scalars(select(AlertDelivery)).one()
        assert stats.gave_up == 1 and row.error == "channel is not configured"


def test_demo_alerts_are_labelled(world, settings):
    watchlist(world, ("cidr", "203.0.113.0/24"))
    with world() as session:
        evaluate(session, settings, utcnow())
        alert = session.scalars(select(Alert)).one()
        assert alert.is_demo is True
