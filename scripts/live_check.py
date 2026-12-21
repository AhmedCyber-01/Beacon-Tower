"""Check integrations against the real public sources using a throwaway database.

    python -m scripts.live_check

Sources that need a key are tried only when the key is set in the environment.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from backend.config import Settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.database.models import CollectionRun
from backend.scheduler.locks import MemoryCoordinator
from backend.services.runner import execute_collection
from backend.services.source_service import create_source

KEV_MIRROR = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
CHECKS = [
    # name, type, url, options, credential setting
    (
        "CISA KEV (cisa.gov)",
        "cisa_kev",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        {},
        None,
    ),
    ("CISA KEV (GitHub mirror)", "cisa_kev", KEV_MIRROR, {}, None),
    (
        "CISA ICS advisories (CSAF)",
        "cisa_csaf",
        "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv",
        {"initial_limit": 3},
        None,
    ),
    (
        "CISA advisories (RSS)",
        "rss",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        {},
        None,
    ),
    ("SANS ISC (RSS)", "rss", "https://isc.sans.edu/rssfeed_full.xml", {}, None),
    ("PyPI updates (RSS transport check)", "rss", "https://pypi.org/rss/updates.xml", {}, None),
    (
        "URLhaus",
        "urlhaus",
        "https://urlhaus-api.abuse.ch/v1",
        {"limit": 25},
        "cred_urlhaus_auth_key",
    ),
    (
        "AlienVault OTX",
        "otx",
        "https://otx.alienvault.com/api/v1",
        {"max_pages": 1, "page_size": 10},
        "cred_otx_api_key",
    ),
]


def run_checks() -> dict:
    results: dict = {}
    with tempfile.TemporaryDirectory() as folder:
        settings = Settings(database_url=f"sqlite:///{Path(folder) / 'live.db'}")
        engine = make_engine(settings.database_url)
        init_db(engine)
        factory = make_session_factory(engine)
        coordinator = MemoryCoordinator()
        for name, kind, url, options, credential in CHECKS:
            if credential and not getattr(settings, credential).get_secret_value():
                results[name] = {
                    "ok": False,
                    "skipped": True,
                    "detail": f"NW_{credential.upper()} not set",
                }
                continue
            try:
                with factory() as session:
                    source_id = create_source(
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
                    ).id
                    session.commit()
                outcome = execute_collection(
                    source_id,
                    session_factory=factory,
                    coordinator=coordinator,
                    settings=settings,
                )
                with factory() as session:
                    run = session.get(CollectionRun, outcome.run_id)
                    results[name] = {
                        "ok": outcome.status == "success" and run.fetched_count > 0,
                        "detail": f"{outcome.status}: fetched={run.fetched_count} new={run.new_count} "
                        f"duplicate={run.duplicate_count} {outcome.detail}".strip(),
                    }
            except ValueError as exc:
                results[name] = {"ok": False, "detail": f"configuration rejected: {exc}"}
        engine.dispose()
    return results


def main() -> int:
    results = run_checks()
    for name, result in results.items():
        label = "SKIP" if result.get("skipped") else "OK  " if result["ok"] else "FAIL"
        print(f"{label}  {name:38} {result['detail']}")
    working = sum(r["ok"] for r in results.values())
    print(f"\n{working} integration check(s) working.")
    return 0 if working >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())
