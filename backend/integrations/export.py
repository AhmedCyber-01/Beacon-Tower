"""CSV and JSON exports of indicators.

Indicator values come from outsiders, so a CSV cell can hold text a spreadsheet would run as a
formula (``=HYPERLINK(...)``). Cells that start with a formula character get a leading
apostrophe, which is the standard way to stop that.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import Observable
from backend.security.sanitizer import clean_text, defang

FIELDS = (
    "type",
    "value",
    "confidence",
    "first_seen",
    "last_seen",
    "source_count",
    "sighting_count",
    "demo_data",
)
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
DEFANGED_TYPES = {"url", "domain", "ipv4", "ipv6", "email"}
MAX_ROWS = 20_000


def csv_safe(value: Any) -> str:
    text = clean_text(value, 2048, single_line=True) if isinstance(value, str) else str(value)
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def query_observables(
    session: Session,
    *,
    types: set[str] | None = None,
    min_confidence: int = 0,
    since: datetime | None = None,
    include_demo: bool = False,
    limit: int = 5000,
) -> list[Observable]:
    query = select(Observable)
    if types:
        query = query.where(Observable.obs_type.in_(types))
    if min_confidence:
        query = query.where(Observable.confidence >= min_confidence)
    if since:
        query = query.where(Observable.last_seen >= since)
    if not include_demo:
        query = query.where(Observable.is_demo.is_(False))
    query = query.order_by(Observable.confidence.desc(), Observable.id).limit(
        max(1, min(limit, MAX_ROWS))
    )
    return list(session.scalars(query))


def row_for(obs: Observable, *, defanged: bool) -> dict[str, Any]:
    value = defang(obs.value) if defanged and obs.obs_type in DEFANGED_TYPES else obs.value
    return {
        "type": obs.obs_type,
        "value": value,
        "confidence": obs.confidence,
        "first_seen": obs.first_seen.isoformat(),
        "last_seen": obs.last_seen.isoformat(),
        "source_count": obs.source_count,
        "sighting_count": obs.sighting_count,
        "demo_data": obs.is_demo,  # True means DEMO DATA
    }


def to_json(rows: list[Observable], *, defanged: bool = False) -> list[dict[str, Any]]:
    return [row_for(o, defanged=defanged) for o in rows]


def to_csv(rows: list[Observable], *, defanged: bool = False) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(FIELDS)
    yield buffer.getvalue()
    for obs in rows:
        buffer.seek(0)
        buffer.truncate()
        row = row_for(obs, defanged=defanged)
        writer.writerow([csv_safe("" if row[f] is None else row[f]) for f in FIELDS])
        yield buffer.getvalue()
