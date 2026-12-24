"""Real data for my public site on Vercel, from public feeds that need no key.

    python -m backend.public_site public/static/site-data.json

It runs my normal collectors, extraction and scoring on a throwaway SQLite file, then saves what
the dashboard API would answer. It never opens my real database and never uses a key.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import event, select, update

from backend import cve_details
from backend.config import Settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import Enrichment, Entity, IntelligenceRecord, Observable
from backend.enrichment.runner import enrich_pending
from backend.errors import CollectionFault
from backend.main import create_app
from backend.processors.ioc_filters import load_lists
from backend.processors.observables import extract_pending
from backend.scheduler.locks import MemoryCoordinator
from backend.scoring.runner import score_pending
from backend.services.runner import execute_collection
from backend.services.source_service import create_source
from backend.utils import utcnow

SOURCES = (
    "CISA KEV (official GitHub mirror)",
    "CISA ICS Advisories (CSAF on GitHub)",
    "CISA Cybersecurity Advisories (RSS)",
    "SANS Internet Storm Center (RSS)",
)
# The public site is only about CVEs. My full project also tracks IPs, hashes, links and domains.
TYPES = frozenset({"cve"})
NEWEST_RECORDS = 250
MAX_OBSERVABLES = 300


class NoDataError(RuntimeError):
    """Every feed failed, so there is nothing honest to show."""


def _stable_id(_mapper: Any, _connection: Any, row: Observable | Entity) -> None:
    """The database is new every time, so ids come from the value and shared links keep working."""
    name = (
        f"{row.obs_type}:{row.value}" if isinstance(row, Observable) else f"{row.kind}:{row.name}"
    )
    row.id = int(hashlib.sha256(name.encode()).hexdigest()[:12], 16)


@contextmanager
def _stable_ids() -> Iterator[None]:
    for model in (Observable, Entity):
        event.listen(model, "before_insert", _stable_id)
    try:
        yield
    finally:
        for model in (Observable, Entity):
            event.remove(model, "before_insert", _stable_id)


def _answers(client: TestClient) -> dict[str, Any]:
    def get(path: str) -> Any:
        answer = client.get(f"/dashboard-api{path}")
        answer.raise_for_status()
        return answer.json()

    page = get("/observables?limit=100")
    while len(page["items"]) < min(page["total"], MAX_OBSERVABLES):
        page["items"] += get(f"/observables?limit=100&offset={len(page['items'])}")["items"]
    entities = get("/entities")
    return {
        "summary": get("/summary"),
        "records": get("/records?limit=8"),
        "observables": page,
        "entities": entities,
        "graph": get("/graph"),
        "observable": {str(o["id"]): get(f"/observables/{o['id']}") for o in page["items"]},
        "entity": {str(e["id"]): get(f"/entities/{e['id']}") for e in entities},
    }


def build(transport: Any = None, resolver: Any = None, ca_bundle: str = "") -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as folder, _stable_ids():
        settings = Settings(
            _env_file=None, database_url=f"sqlite:///{folder}/public.db", ca_bundle=ca_bundle
        )
        engine = make_engine(settings.database_url)
        try:
            init_db(engine)
            factory = make_session_factory(engine)
            entries = json.loads(Path(settings.seed_sources_file).read_text(encoding="utf-8"))
            with factory() as session:
                ids = [
                    create_source(session, {**entry, "enabled": True}, settings).id
                    for entry in entries
                    if entry["source_name"] in SOURCES
                ]
                session.commit()
            extra = {"resolver": resolver} if resolver else {}
            for source_id in ids:
                execute_collection(
                    source_id,
                    session_factory=factory,
                    coordinator=MemoryCoordinator(),
                    settings=settings,
                    transport=transport,
                    **extra,
                )
            with factory() as session:
                _skip_old_records(session)
                extract_pending(
                    session,
                    load_lists(settings.top_sites_file, settings.sinkholes_file),
                    NEWEST_RECORDS,
                    types=TYPES,
                )
                session.commit()
            # This only marks CVEs that are in CISA's exploited list. EPSS comes right after.
            lookup = settings.model_copy(update={"enrich_batch_size": NEWEST_RECORDS * 4})
            enrich_pending(factory, lookup, MemoryCoordinator())
            with factory() as session:
                _add_epss(session, settings, transport, resolver)
                session.commit()
            with factory() as session:
                score_pending(session, settings, utcnow())
                session.commit()
            data = _answers(TestClient(create_app(settings, engine, seed=False)))
            with factory() as session:
                _add_names(session, data["observables"]["items"])
        finally:
            engine.dispose()
    if not data["observables"]["items"]:
        raise NoDataError("no feed answered with anything I could use")
    return data


def _add_epss(session: Any, settings: Settings, transport: Any, resolver: Any) -> None:
    """One request per 100 CVEs. Without an answer the scores just miss their EPSS points."""
    cves = {o.value: o.id for o in session.scalars(select(Observable))}
    client = cve_details.make_client(settings, transport, resolver)
    try:
        scores = asyncio.run(cve_details.epss_scores(client, list(cves)))
    except CollectionFault as exc:
        logging.getLogger("beacon-tower").warning("no EPSS scores this time: %s", exc.error_type)
        return
    now = utcnow()
    for cve, data in scores.items():
        session.add(
            Enrichment(
                observable_id=cves[cve],
                provider="epss",
                status="ok",
                data=data,
                fetched_at=now,
                expires_at=now + timedelta(days=1),
            )
        )


def _add_names(session: Any, items: list[dict[str, Any]]) -> None:
    """A CVE number says little on its own, so the list also shows what CISA calls it."""
    titles = session.scalars(
        select(IntelligenceRecord.title).where(IntelligenceRecord.title.like("CVE-%: %"))
    )
    names = dict(title.split(": ", 1) for title in titles)
    for item in items:
        item["name"] = names.get(item["value"], "")


def _skip_old_records(session: Any) -> None:
    newest = (
        select(IntelligenceRecord.event_id)
        .order_by(IntelligenceRecord.published_at.desc().nulls_last())
        .limit(NEWEST_RECORDS)
    )
    session.execute(
        update(IntelligenceRecord)
        .where(IntelligenceRecord.event_id.not_in(newest))
        .values(
            ioc_revision=IntelligenceRecord.revision, attack_revision=IntelligenceRecord.revision
        )
    )


def to_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


if __name__ == "__main__":
    logging.getLogger("httpx").setLevel(logging.WARNING)
    result = build(ca_bundle=sys.argv[2] if len(sys.argv) > 2 else "")
    Path(sys.argv[1]).write_bytes(to_json(result))
    for source in result["summary"]["sources"]:
        print(source["source_name"], source["health"], source["records"], source["last_error_type"])
    print(len(result["observables"]["items"]), "indicators saved")
