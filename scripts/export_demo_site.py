"""Save the dashboard's answers for the DEMO DATA in one file, for the public demo site.

    python -m scripts.export_demo_site

It fills a throwaway database with the synthetic sample files only, so nothing from my real
database can end up in the file. It stops if anything that isn't demo data shows up.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.config import Settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import Source
from backend.main import create_app
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scoring.runner import score_pending
from backend.utils import utcnow
from scripts.load_samples import SAMPLE_FILE, load

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "deploy" / "vercel" / "demo-data.json"


def export() -> dict:
    with tempfile.TemporaryDirectory() as folder:
        settings = Settings(_env_file=None, database_url=f"sqlite:///{folder}/demo.db")
        engine = make_engine(settings.database_url)
        init_db(engine)
        client = TestClient(create_app(settings, engine))
        factory = make_session_factory(engine)
        for file in (SAMPLE_FILE, ROOT / "data" / "demo_intel.json"):
            load(factory, file)
        lists = load_lists(settings.top_sites_file, settings.sinkholes_file)
        with factory() as session:
            # On the demo site every synthetic source counts as switched on, so its buoy is lit.
            for source in session.scalars(select(Source).where(Source.is_demo)):
                source.enabled = True
            extract_pending(session, lists, 200)
            score_pending(session, settings, utcnow())
            session.commit()

        def get(path: str) -> dict:
            answer = client.get(f"/dashboard-api{path}")
            answer.raise_for_status()
            return answer.json()

        data = {
            "summary": get("/summary"),
            "records": get("/records?limit=8"),
            "observables": get("/observables?limit=100"),
            "entities": get("/entities"),
            "graph": get("/graph"),
        }
        data["observable"] = {
            str(o["id"]): get(f"/observables/{o['id']}") for o in data["observables"]["items"]
        }
        data["entity"] = {str(e["id"]): get(f"/entities/{e['id']}") for e in data["entities"]}
        engine.dispose()
    rows = [*data["records"]["items"], *data["observables"]["items"], *data["entities"]]
    if not data["observables"]["items"] or not all(row["is_demo"] for row in rows):
        raise SystemExit("Refusing to export: found something that is not DEMO DATA.")
    return data


if __name__ == "__main__":
    OUT.write_text(json.dumps(export(), separators=(",", ":"), sort_keys=True) + "\n")
    print("Saved DEMO DATA to", OUT.relative_to(ROOT))
