"""Module 3: grades, decay, scoring, correlation and ATT&CK mapping. All data is synthetic."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from backend.database.models import (
    AttackMapping,
    Enrichment,
    EntityLink,
    IntelligenceRecord,
    Observable,
    ScoreBreakdown,
    Source,
)
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scoring.attack import find_hits, map_pending
from backend.scoring.correlate import correlate_observable
from backend.scoring.decay import KEV_SLOWDOWN, decay_factor, half_life_days
from backend.scoring.engine import compute_score, rescore
from backend.scoring.grades import grade_from_rating, source_grade
from backend.scoring.runner import score_pending
from backend.tests.pipeline_helpers import ingest, text_item
from backend.utils import utcnow

IP = "91.214.124.9"


def run_extraction(factory) -> None:
    with factory() as session:
        extract_pending(session, load_lists())
        session.commit()


def observable(factory, value: str) -> int:
    with factory() as session:
        return session.scalars(select(Observable).where(Observable.value == value)).one().id


# ---- grades and decay ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rating", "letter"), [(0.95, "A"), (0.75, "B"), (0.6, "C"), (0.45, "D"), (0.1, "E")]
)
def test_grade_is_derived_from_the_numeric_rating(rating, letter):
    assert grade_from_rating(rating) == letter


def test_an_operator_grade_beats_the_derived_one():
    source = Source(base_reliability=0.9, admiralty_grade="E")
    assert source_grade(source) == ("E", "set by operator")
    assert source_grade(Source(base_reliability=0.9, admiralty_grade=None))[0] == "A"
    assert source_grade(Source(base_reliability=0.9, admiralty_grade="Z"))[0] == "A"


def test_half_life_defaults_overrides_and_bad_values():
    assert half_life_days("ipv4") == 14
    assert half_life_days("ipv4", {"ipv4": 7}) == 7
    assert half_life_days("nonsense") == 30
    assert half_life_days("ipv4", {"ipv4": -1}) == 30


def test_decay_halves_each_half_life_and_never_goes_negative():
    now = utcnow()
    assert decay_factor(now, now, 14) == pytest.approx(1.0)
    assert decay_factor(now - timedelta(days=14), now, 14) == pytest.approx(0.5)
    assert decay_factor(now - timedelta(days=28), now, 14) == pytest.approx(0.25)
    assert decay_factor(now + timedelta(days=3), now, 14) == pytest.approx(1.0)


# ---- scoring ---------------------------------------------------------------------------


def test_two_good_sources_score_higher_than_one_poor_source(factory, make_source):
    good_a = make_source(source_name="A", base_reliability=0.9)
    good_b = make_source(source_name="B", base_reliability=0.8)
    poor = make_source(source_name="P", base_reliability=0.2)
    ingest(factory, good_a, text_item("1", "r1", f"seen {IP} in a campaign"))
    ingest(factory, good_b, text_item("2", "r2", f"also {IP} again, different words"))
    ingest(factory, poor, text_item("3", "r3", "just 185.220.101.4 here"))
    run_extraction(factory)
    with factory() as session:
        strong = session.scalars(select(Observable).where(Observable.value == IP)).one()
        weak = session.scalars(select(Observable).where(Observable.value == "185.220.101.4")).one()
        now = utcnow()
        high = compute_score(session, strong, now)
        low = compute_score(session, weak, now)
    assert high.score > low.score
    assert len(high.sources) == 2
    assert high.components["corroboration"]["value"] == 0.55
    assert "grade A" in high.components["reliability"]["detail"][0]


def test_breakdown_points_add_up_to_the_score(factory, make_source):
    s = make_source(source_name="A", base_reliability=0.9)
    ingest(factory, s, text_item("1", "r1", f"seen {IP}"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        result = compute_score(session, obs, utcnow())
    parts = sum(result.components[k]["points"] for k in ("reliability", "corroboration", "recency"))
    assert result.score == round(parts)
    # No enrichment yet: its weight went to the others instead of counting as zero.
    assert result.components["enrichment"]["weight"] == 0
    shares = [result.components[k]["weight"] for k in ("reliability", "corroboration", "recency")]
    assert sum(shares) == pytest.approx(1.0, abs=0.01)


def test_enrichment_hits_raise_the_score(factory, make_source):
    s = make_source(source_name="A", base_reliability=0.6)
    ingest(factory, s, text_item("1", "r1", f"seen {IP}"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        before = compute_score(session, obs, utcnow()).score
        now = utcnow()
        session.add(
            Enrichment(
                observable_id=obs.id,
                provider="abuseipdb",
                status="ok",
                data={"abuse_confidence": 100},
                fetched_at=now,
                expires_at=now + timedelta(days=1),
            )
        )
        session.add(
            Enrichment(
                observable_id=obs.id,
                provider="geoip",
                status="ok",
                data={"country_code": "NL"},
                fetched_at=now,
                expires_at=now + timedelta(days=1),
            )
        )
        session.flush()
        after = compute_score(session, obs, utcnow())
    assert after.score > before
    assert after.components["enrichment"]["signals"][0]["provider"] == "abuseipdb"


def test_kev_and_epss_boost_a_cve_and_slow_its_decay(factory, make_source):
    s = make_source(source_name="A", base_reliability=0.7)
    ingest(factory, s, text_item("1", "r1", "CVE-2024-3400 is being exploited"))
    run_extraction(factory)
    with factory() as session:
        cve = session.scalars(select(Observable).where(Observable.obs_type == "cve")).one()
        plain = compute_score(session, cve, utcnow())
        now = utcnow()
        for provider, data in (("kev", {"in_kev": True}), ("epss", {"epss": 0.9})):
            session.add(
                Enrichment(
                    observable_id=cve.id,
                    provider=provider,
                    status="ok",
                    data=data,
                    fetched_at=now,
                    expires_at=now + timedelta(days=1),
                )
            )
        session.flush()
        boosted = compute_score(session, cve, utcnow())
    assert boosted.components["cve_boost"]["points"] >= 20
    assert boosted.score > plain.score
    assert f"half-life {half_life_days('cve') * KEV_SLOWDOWN:g}" in (
        boosted.components["recency"]["detail"][0]
    )


def test_an_old_indicator_decays_and_the_decay_rate_is_configurable(factory, make_source):
    s = make_source(source_name="A", base_reliability=0.9)
    ingest(factory, s, text_item("1", "r1", f"seen {IP}"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        now = obs.last_seen
        fresh = compute_score(session, obs, now).score
        later = now + timedelta(days=60)
        slow = compute_score(session, obs, later, half_lives={"ipv4": 365}).score
        fast = compute_score(session, obs, later).score
    assert fresh > fast
    assert slow > fast


def test_rescore_stores_history_only_when_the_score_moves(factory, make_source):
    s = make_source(source_name="A", base_reliability=0.9)
    ingest(factory, s, text_item("1", "r1", f"seen {IP}"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        now = obs.last_seen
        rescore(session, obs, now)
        rescore(session, obs, now)
        rescore(session, obs, now + timedelta(days=30))
        session.commit()
        rows = list(session.scalars(select(ScoreBreakdown).order_by(ScoreBreakdown.id)))
        assert len(rows) == 2
        assert rows[1].score < rows[0].score
        assert obs.confidence == rows[1].score
        assert obs.scored_at is not None


def test_a_reposted_copy_does_not_count_as_a_second_source(factory, make_source):
    a = make_source(source_name="Original")
    b = make_source(source_name="Repost")
    ingest(factory, a, text_item("1", "same", f"identical text about {IP}"))
    ingest(factory, b, text_item("2", "same", f"identical text about {IP}"))
    run_extraction(factory)
    with factory() as session:
        dup = session.scalars(
            select(IntelligenceRecord).where(IntelligenceRecord.duplicate_of.is_not(None))
        ).all()
        obs = session.scalars(select(Observable)).one()
        result = compute_score(session, obs, utcnow())
    assert dup, "the second identical record should have been marked a duplicate"
    assert len(result.sources) == 1


# ---- correlation -----------------------------------------------------------------------


def test_a_link_needs_two_independent_sources(factory, make_source):
    a = make_source(source_name="A")
    b = make_source(source_name="B")
    ingest(factory, a, text_item("1", "r1", f"Emotet used {IP} for command and control"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        assert correlate_observable(session, obs, utcnow()) == 0
        assert session.scalars(select(EntityLink)).first() is None
    ingest(factory, b, text_item("2", "r2", f"Researchers tie {IP} to Emotet infrastructure"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        assert correlate_observable(session, obs, utcnow()) == 1
        link = session.scalars(select(EntityLink)).one()
        assert link.target_kind == "malware"
        assert link.source_count == 2
        assert link.relation == "co-mentioned"
        assert len(link.evidence) == 2
        assert "Emotet" in link.evidence[0]["snippet"]
        assert link.valid_to is None


def test_links_to_cves_and_actors_and_campaigns(factory, make_source):
    a = make_source(source_name="A")
    b = make_source(source_name="B")
    text = f"APT28 ran Operation Ghost, exploiting CVE-2024-3400 and calling back to {IP}"
    ingest(factory, a, text_item("1", "r1", text))
    ingest(factory, b, text_item("2", "r2", "Different wording: " + text))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable).where(Observable.value == IP)).one()
        assert correlate_observable(session, obs, utcnow()) == 3
        kinds = {link.target_kind for link in session.scalars(select(EntityLink))}
    assert kinds == {"threat-actor", "campaign", "cve"}


def test_a_link_that_stops_being_reported_gets_a_valid_to(factory, make_source):
    a = make_source(source_name="A")
    b = make_source(source_name="B")
    ingest(factory, a, text_item("1", "r1", f"Emotet at {IP}"))
    ingest(factory, b, text_item("2", "r2", f"{IP} is Emotet C2"))
    run_extraction(factory)
    with factory() as session:
        obs = session.scalars(select(Observable)).one()
        correlate_observable(session, obs, utcnow() + timedelta(days=200), expiry_days=90)
        link = session.scalars(select(EntityLink)).one()
        assert link.valid_to is not None
        correlate_observable(session, obs, utcnow(), expiry_days=90)
        assert session.scalars(select(EntityLink)).one().valid_to is None


# ---- ATT&CK ----------------------------------------------------------------------------


def test_explicit_ids_and_phrases_are_mapped_with_evidence():
    text = "The actor used T1566.001 and also powershell to run a second-stage payload."
    hits = {h.technique_id: h for h in find_hits({"content": text})}
    assert hits["T1566.001"].match_type == "explicit"
    assert hits["T1059.001"].match_type == "phrase"
    assert hits["T1105"].rule == "second-stage payload"
    assert "T1566.001" in hits["T1566.001"].snippet
    assert text[hits["T1059.001"].start : hits["T1059.001"].end].lower() == "powershell"


def test_unknown_ids_and_partial_words_do_not_map():
    assert find_hits({"content": "T9999 and T1566.0019 and xpowershelly and Spearphishingly"}) == []
    assert find_hits({"content": ""}) == []


def test_map_pending_stores_mappings_once(factory, make_source):
    s = make_source(source_name="A")
    ingest(
        factory,
        s,
        text_item("1", "Ransomware report", "It deletes shadow copies, then encrypts files."),
    )
    with factory() as session:
        assert map_pending(session)[0] == 1
        session.commit()
        stored = {m.technique_id for m in session.scalars(select(AttackMapping))}
        assert {"T1490", "T1486"} <= stored
        assert map_pending(session) == (0, 0)


# ---- runner ----------------------------------------------------------------------------


def test_score_pending_scores_everything_then_goes_quiet(factory, make_source, settings):
    a = make_source(source_name="A", base_reliability=0.9)
    b = make_source(source_name="B", base_reliability=0.7)
    ingest(factory, a, text_item("1", "r1", f"Emotet phishing campaign uses {IP}"))
    ingest(factory, b, text_item("2", "r2", f"{IP} linked to Emotet, a phishing operation"))
    run_extraction(factory)
    with factory() as session:
        now = utcnow()
        stats = score_pending(session, settings, now)
        session.commit()
        assert stats.scored == 1 and stats.links == 1
        assert stats.records_mapped == 2
        again = score_pending(session, settings, now)
        assert again.scored == 0
        # Decay: after the rescore interval the indicator is picked up again.
        later = score_pending(
            session, settings, now + timedelta(seconds=settings.rescore_interval_seconds + 1)
        )
        assert later.scored == 1


def test_two_feeds_from_cisa_count_as_one_source(factory, make_source):
    from backend.scoring.engine import compute_score
    from backend.utils import utcnow

    raw = "https://raw.githubusercontent.com/cisagov/kev-data/develop/kev.json"
    for number, address in enumerate((raw, "https://www.cisa.gov/all.xml")):
        source = make_source("rss", address)
        ingest(factory, source, text_item(str(number), "Advisory", f"CVE-2024-3400 note {number}"))
    run_extraction(factory)
    with factory() as session:
        (cve,) = session.scalars(select(Observable))
        result = compute_score(session, cve, utcnow())
    assert len(result.sources) == 2
    assert result.components["corroboration"]["detail"] == ["1 independent source(s)"]
