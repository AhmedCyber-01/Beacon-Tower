import subprocess
import sys
from datetime import UTC

from sqlalchemy import create_engine, inspect

from backend.database.models import Base
from backend.scheduler.pipeline_jobs import run_enrichment, run_extraction
from backend.stix.exporter import build_bundle
from backend.tests.helpers import Router, kev, public_resolver
from backend.tests.pipeline_helpers import ingest, text_item


def test_extraction_task_processes_pending_records_and_locks(
    factory, make_source, settings, coordinator
):
    source = make_source(source_name="A")
    ingest(factory, source, text_item("1", "R", "bad 91.214.124.9"))
    held = coordinator.acquire_lock("extract", 60)
    assert run_extraction(factory, settings, coordinator)["status"] == "skipped"
    coordinator.release_lock("extract", held)
    result = run_extraction(factory, settings, coordinator)
    assert result["status"] == "done" and result["iocs_kept"] == 1
    assert run_extraction(factory, settings, coordinator)["records"] == 0
    assert coordinator.acquire_lock("extract", 60)  # lock was released afterwards


def test_enrichment_task_skips_when_locked_and_reports_skipped_providers(
    factory, settings, coordinator
):
    held = coordinator.acquire_lock("enrich", 60)
    assert run_enrichment(factory, settings, coordinator)["status"] == "skipped"
    coordinator.release_lock("enrich", held)
    result = run_enrichment(
        factory, settings, coordinator, transport=Router({}).transport, resolver=public_resolver
    )
    assert result["status"] == "done" and "epss" in result["skipped_providers"]


def test_collection_to_stix_end_to_end(factory, make_source, settings, coordinator, run):
    """Collect (mocked KEV feed) -> extract -> enrich -> export, through the real pipeline."""
    source = make_source(source_name="CISA KEV", source_type="cisa_kev")
    router = Router({"feeds.example.org": {"body": kev("CVE-2026-0001", "CVE-2026-0002")}})
    outcome = run(source, router)
    assert outcome.status == "success"
    cfg = settings.model_copy(update={"enrich_external": True})
    assert run_extraction(factory, cfg, coordinator)["new_observables"] == 2
    epss = Router(
        {
            "api.first.org": {
                "body": {
                    "data": [
                        {
                            "cve": "CVE-2026-0001",
                            "epss": "0.5",
                            "percentile": "0.9",
                            "date": "2026-12-20",
                        }
                    ]
                }
            },
            "services.nvd.nist.gov": {"body": {"vulnerabilities": []}},
        }
    )
    assert (
        run_enrichment(
            factory, cfg, coordinator, transport=epss.transport, resolver=public_resolver
        )["errors"]
        == 0
    )
    with factory() as session:
        bundle = build_bundle(session)
    vulns = {o["name"]: o for o in bundle["objects"] if o["type"] == "vulnerability"}
    assert set(vulns) == {"CVE-2026-0001", "CVE-2026-0002"}
    assert vulns["CVE-2026-0001"]["x_beacon_tower_kev"]["in_kev"] is True
    assert vulns["CVE-2026-0001"]["x_beacon_tower_epss"]["epss"] == 0.5


def _alembic(url, *args):
    env = {"PATH": "/usr/bin:/bin", "NW_DATABASE_URL": url}
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-x", f"url={url}", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_migrations_build_the_same_schema_as_the_models(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    result = _alembic(url, "upgrade", "head")
    assert result.returncode == 0, result.stderr
    tables = set(inspect(create_engine(url)).get_table_names())
    assert set(Base.metadata.tables) <= tables
    assert _alembic(url, "check").returncode == 0  # models and migrations agree


def _dummy_row(table, **given):
    """A value for every NOT NULL column, so old schemas can be filled without the ORM."""
    from datetime import datetime

    import sqlalchemy as sa

    row = dict(given)
    for column in table.columns:
        if column.name in row or column.nullable or column.server_default is not None:
            continue
        kind = column.type
        if isinstance(kind, sa.Boolean):
            row[column.name] = False
        elif isinstance(kind, sa.Integer):
            row[column.name] = 0
        elif isinstance(kind, sa.Float):
            row[column.name] = 0.5
        elif isinstance(kind, sa.JSON):
            row[column.name] = [] if column.name == "allowed_domains" else {}
        elif isinstance(kind, sa.DateTime):
            row[column.name] = datetime.now(UTC)
        else:
            row[column.name] = "x"
    return row


def test_migrations_upgrade_a_module_1_database_without_losing_rows(tmp_path):
    import sqlalchemy as sa

    url = f"sqlite:///{tmp_path / 'old.db'}"
    assert _alembic(url, "upgrade", "0001").returncode == 0  # the Module 1 schema
    engine = create_engine(url)
    sources = sa.Table("sources", sa.MetaData(), autoload_with=engine)
    with engine.begin() as connection:
        connection.execute(
            sources.insert().values(_dummy_row(sources, source_name="SYNTHETIC old", id=1))
        )
        connection.execute(
            sources.insert().values(_dummy_row(sources, source_name="Real old", id=2))
        )
    assert _alembic(url, "upgrade", "head").returncode == 0
    inspector = inspect(create_engine(url))
    assert {"observables", "enrichments", "entities"} <= set(inspector.get_table_names())
    assert "ioc_revision" in {c["name"] for c in inspector.get_columns("intelligence_records")}
    with create_engine(url).connect() as connection:
        flags = dict(connection.exec_driver_sql("SELECT source_name, is_demo FROM sources").all())
    assert flags == {"SYNTHETIC old": 1, "Real old": 0}  # the sample source gets its DEMO flag
    assert _alembic(url, "upgrade", "head").returncode == 0  # running it twice is fine


def test_migrations_are_a_noop_on_a_create_all_database(tmp_path):
    url = f"sqlite:///{tmp_path / 'created.db'}"
    Base.metadata.create_all(create_engine(url))
    assert _alembic(url, "upgrade", "head").returncode == 0
