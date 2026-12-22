from sqlalchemy import select

from backend.database.models import (
    Entity,
    EntityMention,
    IntelligenceRecord,
    Observable,
    ObservableSighting,
)
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_from_record, extract_pending
from backend.tests.pipeline_helpers import ingest, text_item

LISTS = load_lists()


def extract_all(factory):
    with factory() as session:
        stats = extract_pending(session, LISTS)
        session.commit()
        return stats


def test_extracts_and_stores_evidence(factory, make_source):
    source = make_source(source_name="A")
    ingest(
        factory,
        source,
        text_item(
            "1",
            "Loader report",
            "C2 at hxxp://bad-c2[.]xyz/gate and 91.214.124.9. See CVE-2024-3400.",
            published="2026-12-01T10:00:00Z",
        ),
    )
    stats = extract_all(factory)
    assert stats.records == 1 and stats.new_observables >= 3
    with factory() as session:
        values = {(o.obs_type, o.value) for o in session.scalars(select(Observable))}
        assert {
            ("ip" + "v4", "91.214.124.9"),
            ("domain", "bad-c2.xyz"),
            ("cve", "CVE-2024-3400"),
        } <= values
        sighting = session.scalar(
            select(ObservableSighting).join(Observable).where(Observable.value == "bad-c2.xyz")
        )
        assert sighting.field == "content" and sighting.was_defanged
        assert "bad-c2.xyz" in sighting.snippet
        assert sighting.seen_at.isoformat().startswith("2026-12-01")


def test_dedup_across_sources_tracks_first_last_and_count(factory, make_source):
    a, b = make_source(source_name="A"), make_source(source_name="B")
    ingest(
        factory,
        a,
        text_item("1", "First", "bad host 91.214.124.9", published="2026-11-01T00:00:00Z"),
    )
    ingest(
        factory, b, text_item("2", "Second", "again 91.214.124.9", published="2026-12-05T00:00:00Z")
    )
    ingest(
        factory,
        b,
        text_item("3", "Third", "and again 91.214.124.9", published="2026-12-06T00:00:00Z"),
    )
    extract_all(factory)
    with factory() as session:
        (obs,) = session.scalars(select(Observable).where(Observable.value == "91.214.124.9"))
        assert obs.source_count == 2 and obs.sighting_count >= 3
        assert obs.first_seen.date().isoformat() == "2026-11-01"
        assert obs.last_seen.date().isoformat() == "2026-12-06"
        assert not obs.is_demo


def test_extraction_is_idempotent_and_follows_record_revisions(factory, make_source):
    source = make_source(source_name="A")
    ingest(factory, source, text_item("1", "Report", "old indicator 91.214.124.9"))
    extract_all(factory)
    assert extract_all(factory).records == 0  # nothing pending
    ingest(factory, source, text_item("1", "Report", "new indicator 45.77.10.20 only"))
    stats = extract_all(factory)
    assert stats.records == 1
    with factory() as session:
        values = {o.value for o in session.scalars(select(Observable))}
        assert "45.77.10.20" in values and "91.214.124.9" not in values  # stale one removed


def test_race_on_the_same_value_does_not_create_two_rows(factory, make_source):
    source = make_source(source_name="A")
    ingest(
        factory,
        source,
        text_item("1", "One", "91.214.124.9"),
        text_item("2", "Two", "91.214.124.9 again"),
    )
    extract_all(factory)
    with factory() as session:
        assert (
            len(list(session.scalars(select(Observable).where(Observable.value == "91.214.124.9"))))
            == 1
        )


def test_false_positives_are_counted_not_stored(factory, make_source):
    source = make_source(source_name="A")
    ingest(
        factory,
        source,
        text_item("1", "Noise", "10.0.0.1 8.8.8.8 www.google.com real 91.214.124.9"),
    )
    stats = extract_all(factory)
    assert stats.dropped["private or reserved address"] == 1
    assert stats.dropped["well-known benign service"] == 1
    with factory() as session:
        assert [o.value for o in session.scalars(select(Observable))] == ["91.214.124.9"]


def test_demo_sources_produce_demo_observables_and_mixed_ones_are_real(factory, make_source):
    demo = make_source(source_name="SYNTHETIC demo", is_demo=True)
    real = make_source(source_name="Real feed")
    ingest(factory, demo, text_item("1", "Demo", "198.51.100.23 only demo, 91.214.124.9 shared"))
    ingest(factory, real, text_item("2", "Real", "91.214.124.9 seen for real"))
    extract_all(factory)
    with factory() as session:
        flags = {o.value: o.is_demo for o in session.scalars(select(Observable))}
        assert flags == {"198.51.100.23": True, "91.214.124.9": False}


def test_entities_are_matched_with_evidence(factory, make_source):
    source = make_source(source_name="A")
    ingest(
        factory,
        source,
        text_item(
            "1",
            "Campaign",
            "Fancy Bear and Emotet were used. The word emotet alone, lowercase, is ignored.",
        ),
    )
    extract_all(factory)
    with factory() as session:
        names = {(e.kind, e.name) for e in session.scalars(select(Entity))}
        assert names == {("threat-actor", "APT28"), ("malware", "Emotet")}
        mention = session.scalar(select(EntityMention).join(Entity).where(Entity.name == "APT28"))
        assert mention.snippet.startswith("Fancy Bear") and mention.field == "content"


def test_extract_from_record_directly_handles_missing_source_text(factory, make_source):
    source = make_source(source_name="A")
    ingest(factory, source, text_item("1", "Nothing here", "plain words only"))
    with factory() as session:
        record = session.scalar(select(IntelligenceRecord))
        stats = extract_from_record(session, record, LISTS)
        assert stats.iocs_kept == 0 and record.ioc_revision == record.revision


def test_vulnerability_catalogues_only_give_cves(factory, make_source):
    """Their links are vendor help pages and their numbers are versions, not threats."""
    text = "CVE-2024-3400 fixed in 91.214.124.9. Notes: https://vendor-help.xyz/page"
    for number, kind in enumerate(("cisa_kev", "cisa_csaf")):
        source = make_source(kind, source_name=kind)
        ingest(factory, source, text_item(str(number), "Advisory", text))
    extract_all(factory)
    with factory() as session:
        assert {o.obs_type for o in session.scalars(select(Observable))} == {"cve"}


def test_extraction_can_be_limited_to_some_types(factory, make_source):
    ingest(factory, make_source(), text_item("1", "Note", "91.214.124.9 and bad-c2[.]xyz"))
    with factory() as session:
        extract_pending(session, LISTS, types=frozenset({"ipv4"}))
        assert [o.value for o in session.scalars(select(Observable))] == ["91.214.124.9"]


def test_a_network_range_is_not_read_as_one_address(factory, make_source):
    text = "Scans from 91.92.47.0/24 and 91.92.40.12, then 45.148.10.7."
    ingest(factory, make_source(), text_item("1", "Diary", text))
    extract_all(factory)
    with factory() as session:
        found = {o.value for o in session.scalars(select(Observable))}
    assert found == {"91.92.40.12", "45.148.10.7"}
