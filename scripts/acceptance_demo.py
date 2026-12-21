"""Demonstrate the acceptance criteria against real public data.

    python -m scripts.acceptance_demo
    python -m scripts.acceptance_demo --kev-url <url> --rss-url <url>

Uses a temporary database. The only simulated part is the outage in step 5,
which is injected by a transport that fails once before using the real network.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

import httpx
from sqlalchemy import select

from backend.config import Settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import CollectionRun, IntelligenceRecord, Source
from backend.scheduler.locks import MemoryCoordinator
from backend.services.monitoring import dashboard_summary
from backend.services.runner import execute_collection
from backend.services.source_service import create_source
from scripts.live_check import KEV_MIRROR

CSAF_URL = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv"
REQUIRED = (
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
)


class FailOnce(httpx.AsyncBaseTransport):
    """Raise a connection error on the first request, then use the real network."""

    def __init__(self, settings: Settings):
        verify: object = True
        if settings.ca_bundle:
            import ssl

            verify = ssl.create_default_context(cafile=settings.ca_bundle)
        self.real = httpx.AsyncHTTPTransport(
            verify=verify, proxy=settings.egress_proxy or None, trust_env=False
        )
        self.failed = False

    async def handle_async_request(self, request):
        if not self.failed:
            self.failed = True
            raise httpx.ConnectError("simulated outage", request=request)
        return await self.real.handle_async_request(request)

    async def aclose(self):
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kev-url", default=KEV_MIRROR)
    parser.add_argument("--rss-url", default="https://isc.sans.edu/rssfeed_full.xml")
    args = parser.parse_args()
    checks: list[tuple[str, bool]] = []

    with tempfile.TemporaryDirectory() as folder:
        settings = Settings(database_url=f"sqlite:///{Path(folder) / 'demo.db'}")
        engine = make_engine(settings.database_url)
        init_db(engine)
        factory = make_session_factory(engine)
        coordinator = MemoryCoordinator()

        def add(name, kind, url, **options):
            with factory() as session:
                source = create_source(
                    session,
                    {
                        "source_name": name,
                        "source_type": kind,
                        "base_url": url,
                        "enabled": True,
                        "polling_interval": 3600,
                        "options": options,
                    },
                    settings,
                )
                session.commit()
                return source.id

        def collect(source_id, **kwargs):
            outcome = execute_collection(
                source_id,
                session_factory=factory,
                coordinator=coordinator,
                settings=settings,
                **kwargs,
            )
            with factory() as session:
                run = session.get(CollectionRun, outcome.run_id)
                name = session.get(Source, source_id).source_name
                print(
                    f"  {name:28} {run.status:8} fetched={run.fetched_count:5} "
                    f"new={run.new_count:5} duplicate={run.duplicate_count:5} "
                    f"rejected={run.rejected_count} {outcome.detail}"
                )
            return outcome

        print("\n1. Three public integrations")
        kev = add("CISA KEV", "cisa_kev", args.kev_url)
        ids = [
            kev,
            add("CISA CSAF advisories", "cisa_csaf", CSAF_URL, initial_limit=5),
            add("RSS feed", "rss", args.rss_url),
        ]
        outcomes = [collect(i) for i in ids]
        checks.append(
            ("three integrations collected data", all(o.status == "success" for o in outcomes))
        )

        print("\n2. Normalised record (one per source)")
        with factory() as session:
            complete = True
            for source_id in ids:
                record = session.scalar(
                    select(IntelligenceRecord)
                    .where(IntelligenceRecord.source_id == source_id)
                    .limit(1)
                )
                if record is None:
                    complete = False
                    continue
                complete &= all(hasattr(record, field) for field in REQUIRED)
                for field in REQUIRED:
                    print(f"  {field:18} {str(getattr(record, field))[:90]!r}")
                print()
        checks.append(("every source produced the common schema", complete))

        print("3. Deduplication (a second source serving the same KEV catalogue)")
        copy = add("CISA KEV second copy", "cisa_kev", args.kev_url)
        collect(copy)
        with factory() as session:
            totals = dashboard_summary(session)["totals"]
            duplicate = session.scalar(
                select(IntelligenceRecord)
                .where(
                    IntelligenceRecord.source_id == copy,
                    IntelligenceRecord.duplicate_of.is_not(None),
                )
                .limit(1)
            )
        checks.append(("duplicates detected", duplicate is not None))

        print("\n4. Source attribution for one finding")
        if duplicate is not None:
            with factory() as session:
                original = session.get(IntelligenceRecord, duplicate.duplicate_of)
                for record in (original, duplicate):
                    print(f"  {record.source_name:24} {record.source_url}")
            checks.append(
                ("both sources attributed", original.source_name != duplicate.source_name)
            )

        print("\n5. Recoverable failure (simulated outage, then retry)")
        flaky = add("CSAF behind an outage", "cisa_csaf", CSAF_URL, initial_limit=2)
        transport = FailOnce(settings)
        first = collect(flaky, transport=transport)
        second = collect(flaky, transport=transport, attempt=1, trigger="retry")
        checks.append(
            (
                "failure recorded as retryable, retry succeeded",
                first.status == "failed" and first.retryable and second.status == "success",
            )
        )

        print("\n6. Dashboard statistics from the database")
        with factory() as session:
            totals = dashboard_summary(session)["totals"]
        for name, value in totals.items():
            print(f"  {name:22} {value}")
        engine.dispose()

    print("\nResult")
    for name, passed in checks:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
    return 0 if len(checks) == 5 and all(p for _, p in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
