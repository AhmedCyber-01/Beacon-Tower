"""Load a few synthetic records that contain indicators, for demos and the dashboard.

    python -m scripts.load_demo_iocs

Everything it creates sits under sources named "SYNTHETIC ..." with is_demo set, so the
API, the database and the STIX export all label it DEMO DATA. Safe to run twice.
"""

from __future__ import annotations

from pathlib import Path

from backend.database.db import get_session_factory, init_db
from scripts.load_samples import load

DEMO_FILE = Path(__file__).resolve().parent.parent / "data" / "demo_intel.json"

if __name__ == "__main__":
    init_db()
    print("Loaded DEMO DATA records:", load(get_session_factory(), DEMO_FILE))
