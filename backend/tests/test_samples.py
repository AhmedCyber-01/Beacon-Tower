import json

from backend.database.models import IntelligenceRecord
from scripts.load_samples import SAMPLE_FILE, load

REQUIRED = {
    "event_id",
    "source_id",
    "source_name",
    "title",
    "description",
    "content",
    "published_at",
    "collected_at",
    "source_url",
    "content_hash",
    "content_type",
    "tags",
    "extraction_status",
}


def test_sample_file_matches_the_schema_and_loads(factory):
    document = json.loads(SAMPLE_FILE.read_text())
    assert "SYNTHETIC" in document["_notice"]
    assert all(REQUIRED <= set(r) for r in document["normalised_records"])
    first = load(factory)
    assert (first["new"], first["duplicate"], first["rejected"]) == (5, 1, 0)
    assert load(factory)["unchanged"] == 6
    with factory() as session:
        loaded = {r.content_hash for r in session.query(IntelligenceRecord)}
    assert loaded == {r["content_hash"] for r in document["normalised_records"]}
