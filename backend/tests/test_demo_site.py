"""The public demo site must only ever contain DEMO DATA."""

import json

from scripts.export_demo_site import OUT, export


def test_export_has_only_demo_data():
    data = export()
    assert data["observables"]["total"] == len(data["observables"]["items"]) > 5
    assert all(o["is_demo"] for o in data["observables"]["items"])
    assert set(data["observable"]) == {str(o["id"]) for o in data["observables"]["items"]}
    assert data["graph"]["edges"]


def test_saved_file_matches_what_the_dashboard_reads():
    saved = json.loads(OUT.read_text())
    assert set(saved) == set(export())
    rows = [*saved["records"]["items"], *saved["observables"]["items"], *saved["entities"]]
    assert rows and all(row["is_demo"] for row in rows)
    assert all(s["records"] == 0 for s in saved["summary"]["sources"] if not s["is_demo"])
