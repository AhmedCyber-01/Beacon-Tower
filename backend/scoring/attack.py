"""Map records to MITRE ATT&CK techniques, and keep the words that justify each mapping.

Two rules only, both easy to audit:

* ``explicit``: the record contains a technique id such as ``T1566.001`` that is in our list.
* ``phrase``: the record contains one of the technique's phrases as whole words.

Nothing is guessed. A technique appears only with a snippet that shows why.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.database.models import AttackMapping, IntelligenceRecord
from backend.processors.observables import FIELDS, _fields_to_scan, make_snippet

TECHNIQUES_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "attack_techniques.json"
ID_PATTERN = re.compile(r"(?<![\w.])T\d{4}(?:\.\d{3})?(?![\w.])")
MAX_TEXT = 200_000


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    phrases: tuple[str, ...]


def load_techniques(path: Path = TECHNIQUES_FILE) -> dict[str, Technique]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        t["id"]: Technique(t["id"], t["name"], t["tactic"], tuple(t.get("phrases", [])))
        for t in data.get("techniques", [])
    }


_CACHE: tuple[dict[str, Technique], list[tuple[Technique, str, re.Pattern[str]]]] | None = None


def _compiled() -> tuple[dict[str, Technique], list[tuple[Technique, str, re.Pattern[str]]]]:
    global _CACHE
    if _CACHE is None:
        techniques = load_techniques()
        rules = [
            (t, phrase, re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.IGNORECASE))
            for t in techniques.values()
            for phrase in t.phrases
        ]
        _CACHE = (techniques, rules)
    return _CACHE


@dataclass
class Hit:
    technique_id: str
    match_type: str
    field: str
    start: int
    end: int
    snippet: str
    rule: str


def find_hits(fields: dict[str, str]) -> list[Hit]:
    """One hit per (technique, field): the first match is evidence enough."""
    techniques, rules = _compiled()
    seen: set[tuple[str, str]] = set()
    hits: list[Hit] = []
    for name, text in fields.items():
        text = (text or "")[:MAX_TEXT]
        for id_match in ID_PATTERN.finditer(text):
            match = id_match
            tid = match.group(0)
            if tid in techniques and (tid, name) not in seen:
                seen.add((tid, name))
                hits.append(
                    Hit(
                        tid,
                        "explicit",
                        name,
                        match.start(),
                        match.end(),
                        make_snippet(text, match.start(), match.end()),
                        f"id {tid}",
                    )
                )
        for technique, phrase, regex in rules:
            if (technique.id, name) in seen:
                continue
            found = regex.search(text)
            if found:
                match = found
                seen.add((technique.id, name))
                hits.append(
                    Hit(
                        technique.id,
                        "phrase",
                        name,
                        match.start(),
                        match.end(),
                        make_snippet(text, match.start(), match.end()),
                        phrase,
                    )
                )
    return hits


def map_record(session: Session, record: IntelligenceRecord) -> int:
    """Replace this record's mappings with fresh ones. Returns how many it stored."""
    session.execute(delete(AttackMapping).where(AttackMapping.event_id == record.event_id))
    fields = {
        name: getattr(record, name) or "" for name in _fields_to_scan(record) if name in FIELDS
    }
    hits = find_hits(fields)
    for hit in hits:
        session.add(
            AttackMapping(
                event_id=record.event_id,
                source_id=record.source_id,
                technique_id=hit.technique_id,
                match_type=hit.match_type,
                field=hit.field,
                start=hit.start,
                end=hit.end,
                snippet=hit.snippet,
                matched_rule=hit.rule[:120],
            )
        )
    record.attack_revision = record.revision
    session.flush()
    return len(hits)


def map_pending(session: Session, limit: int = 200) -> tuple[int, int]:
    """Map records that were never mapped, or changed since. Returns (records, mappings)."""
    pending = list(
        session.scalars(
            select(IntelligenceRecord)
            .where(IntelligenceRecord.attack_revision < IntelligenceRecord.revision)
            .order_by(IntelligenceRecord.collected_at)
            .limit(limit)
        )
    )
    return len(pending), sum(map_record(session, record) for record in pending)
