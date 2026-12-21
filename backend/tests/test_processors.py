from datetime import timedelta

import pytest
from sqlalchemy import select

from backend.database.models import CollectionRun, IntelligenceRecord, RawDocument, Source
from backend.errors import MalformedResponseError
from backend.processors.deduplicator import compute_content_hash, make_event_id
from backend.processors.normalizer import (
    RawItem,
    load_json,
    normalize_item,
    parse_feed,
    parse_html_page,
    parse_plain_text,
)
from backend.processors.pipeline import process_items
from backend.processors.reliability import (
    combine,
    freshness_score,
    historical_accuracy,
    update_reliability,
)
from backend.processors.validator import RecordValidationError, validate_record
from backend.tests.helpers import rss
from backend.utils import parse_datetime, utcnow

FALLBACK = "https://feeds.example.org/"


def item(external_id="a", title="Title", content="Body text", **extra):
    return RawItem(
        external_id=external_id,
        raw=f"{external_id}|{title}|{content}".encode(),
        content_type="text",
        source_url=FALLBACK + external_id,
        title=title,
        content=content,
        published_at="2026-01-02T03:04:05Z",
        **extra,
    )


@pytest.mark.parametrize(
    "value",
    [
        "2026-01-05T10:00:00Z",
        "2026-01-05 10:00:00 UTC",
        "Mon, 05 Jan 2026 10:00:00 GMT",
        1767607200,
        "1767607200",
        "2026-01-05",
    ],
)
def test_date_formats(value):
    assert parse_datetime(value).date().isoformat() == "2026-01-05"


@pytest.mark.parametrize("value", [None, "", "yesterday", 10**20, True, "9" * 100])
def test_bad_dates(value):
    assert parse_datetime(value) is None


def test_rss_atom_and_rdf():
    parsed = parse_feed(rss(("1", "One", "&lt;b&gt;bold&lt;/b&gt;")).encode(), FALLBACK)
    assert normalize_item(parsed[0], FALLBACK)["content"] == "bold"
    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>urn:1</id><title>A</title>
      <link rel="alternate" href="https://feeds.example.org/a"/><summary>S</summary>
      <updated>2026-01-05T00:00:00Z</updated><category term="CVE"/></entry></feed>"""
    entry = parse_feed(atom, FALLBACK)[0]
    assert (entry.external_id, entry.source_url, entry.tags) == (
        "urn:1",
        "https://feeds.example.org/a",
        ["CVE"],
    )
    rdf = b"""<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
      xmlns="http://purl.org/rss/1.0/"><channel/><item><title>R</title>
      <link>https://feeds.example.org/r</link></item></rdf:RDF>"""
    assert parse_feed(rdf, FALLBACK)[0].title == "R"


@pytest.mark.parametrize(
    "document",
    [
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss>&b;</rss>',
        b'<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss><channel>&x;</channel></rss>',
        b"<rss><channel><item>",
        b"<html><body>not a feed</body></html>",
        b"<rss></rss>",
        b"",
    ],
)
def test_hostile_or_broken_feeds_rejected(document):
    with pytest.raises(MalformedResponseError):
        parse_feed(document, FALLBACK)


@pytest.mark.parametrize("raw", [b"{", b"[" * 200_000, b""])
def test_bad_json_rejected(raw):
    with pytest.raises(MalformedResponseError):
        load_json(raw)


def test_html_and_plain_text():
    page = parse_html_page(
        b"<html><head><title>Page</title></head><body><p>Hi</p><script>x()</script></body></html>",
        FALLBACK,
    )
    fields = normalize_item(page, FALLBACK)
    assert (fields["title"], fields["content"], fields["content_type"]) == ("Page", "Hi", "html")
    text = normalize_item(parse_plain_text(b"\nFirst line\nmore", FALLBACK), FALLBACK)
    assert text["title"] == "First line" and text["content_type"] == "text"


def test_extraction_status():
    assert normalize_item(item(description="d"), FALLBACK)["extraction_status"] == "complete"
    assert normalize_item(item(), FALLBACK)["extraction_status"] == "partial"
    assert normalize_item(item(content="x" * 300_000), FALLBACK)["extraction_status"] == "truncated"
    assert normalize_item(item(title="", content=""), FALLBACK)["extraction_status"] == "failed"
    headline = normalize_item(item(content="", title="Only a headline"), FALLBACK)
    assert headline["content"] == "Only a headline"


def test_validator_rejects_bad_records_and_future_dates():
    base = dict(
        event_id=make_event_id(1, "a"),
        source_id=1,
        source_name="s",
        external_id="a",
        title="t",
        description="",
        content="c",
        published_at=utcnow() + timedelta(days=400),
        collected_at=utcnow(),
        source_url=FALLBACK,
        content_hash="0" * 64,
        content_type="json",
        tags=[],
        extraction_status="complete",
    )
    assert validate_record(base).published_at is None
    for change in (
        {"title": ""},
        {"content_hash": "x"},
        {"source_url": "javascript:1"},
        {"content_type": "exe"},
    ):
        with pytest.raises(RecordValidationError):
            validate_record({**base, **change})


def test_content_hash_ignores_case_and_spacing():
    assert compute_content_hash("A  Title", "Body\n\ntext") == compute_content_hash(
        "a title", "BODY text"
    )
    assert compute_content_hash("a", "b c") != compute_content_hash("a b", "c")


@pytest.fixture
def ingest(factory, make_source):
    def go(source_id, *items):
        with factory() as session:
            run = CollectionRun(source_id=source_id, status="success")
            session.add(run)
            session.flush()
            stats = process_items(session, session.get(Source, source_id), run.id, list(items))
            run.new_count, run.updated_count = stats.new, stats.updated
            run.duplicate_count = stats.duplicate
            session.commit()
            return stats

    return go


def records(factory):
    with factory() as session:
        return {
            (r.source_id, r.external_id): r for r in session.scalars(select(IntelligenceRecord))
        }


def test_dedup_levels_and_attribution(factory, make_source, ingest):
    one, two = make_source(), make_source()
    assert ingest(one, item()).new == 1
    assert ingest(one, item()).unchanged == 1
    assert ingest(two, item(external_id="other", content="BODY   TEXT")).duplicate == 1
    stored = records(factory)
    assert len(stored) == 2
    first, copy = stored[(one, "a")], stored[(two, "other")]
    assert first.seen_count == 2 and first.duplicate_of is None
    assert copy.duplicate_of == first.event_id
    assert copy.source_name != first.source_name and copy.source_url != first.source_url


def test_same_item_twice_in_one_batch(factory, make_source, ingest):
    stats = ingest(make_source(), item(), item(), item(external_id="b"))
    assert (stats.new, stats.unchanged, stats.duplicate) == (1, 1, 1)


def test_update_keeps_history_and_promotes_followers(factory, make_source, ingest):
    one, two, three = make_source(), make_source(), make_source()
    ingest(one, item())
    ingest(two, item())
    ingest(three, item())
    assert ingest(one, item(content="Corrected body")).updated == 1
    stored = records(factory)
    changed, second, third = stored[(one, "a")], stored[(two, "a")], stored[(three, "a")]
    assert changed.revision == 2 and changed.duplicate_of is None
    assert second.duplicate_of is None and third.duplicate_of == second.event_id
    with factory() as session:
        assert (
            len(list(session.scalars(select(RawDocument).where(RawDocument.source_id == one)))) == 2
        )


def test_raw_and_normalised_are_separate(factory, make_source, ingest):
    source = make_source()
    ingest(source, item(content="<b>keep   raw</b>"))
    with factory() as session:
        record = session.scalar(select(IntelligenceRecord))
        raw = session.get(RawDocument, record.raw_document_id)
        assert b"<b>keep   raw</b>" in raw.raw_body
        assert record.content == "<b>keep raw</b>"  # plain text input stays literal text


def test_one_bad_item_does_not_lose_the_batch(factory, make_source, ingest):
    stats = ingest(
        make_source(), item("a"), item("b", title="", content=""), item("c", content="z")
    )
    assert (stats.new, stats.rejected) == (2, 1)


def test_reliability_formulae():
    assert historical_accuracy(0, 0, 0.5) is None
    assert historical_accuracy(1, 0, 0.5) == pytest.approx(2 / 3)
    now = utcnow()
    assert freshness_score(now, 60, now) == 1
    assert freshness_score(now - timedelta(seconds=600), 60, now) == 0
    assert freshness_score(None, 60, now) == 0
    assert combine(0.6) == 0.6
    assert combine(0.5, accuracy=1, availability=1, originality=1, freshness=1) == 1


def test_reliability_never_changes_claim_status(factory, make_source, ingest):
    source_id = make_source(base_reliability=1.0)
    ingest(source_id, item())
    with factory() as session:
        source = session.get(Source, source_id)
        source.last_successful_run = utcnow()
        snapshot = update_reliability(session, source)
        assert snapshot.rating > 0.9
        assert session.scalar(select(IntelligenceRecord.claim_status)) == "unverified"
