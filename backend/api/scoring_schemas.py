"""Response models for scores, links and ATT&CK mappings."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel

DEMO_NOTE = "DEMO DATA"


class ScoreOut(BaseModel):
    observable_id: int
    score: int | None
    scored_at: datetime | None
    formula_version: str | None
    components: dict[str, Any]
    is_demo: bool
    label: str | None = None


class ScoreHistoryPoint(BaseModel):
    score: int
    computed_at: datetime
    formula_version: str


class ScoreDetail(ScoreOut):
    history: list[ScoreHistoryPoint]


class EvidenceOut(BaseModel):
    event_id: str
    source_id: int
    source_name: str | None = None
    snippet: str


class LinkOut(BaseModel):
    id: int
    kind: str  # malware | threat-actor | campaign | cve
    relation: str
    target_id: int
    target_type: str  # entity | observable
    target_name: str
    source_count: int
    source_ids: list[int]
    valid_from: datetime
    last_seen: datetime
    valid_to: datetime | None
    evidence: list[EvidenceOut]
    is_demo: bool
    label: str | None = None


class AttackOut(BaseModel):
    technique_id: str
    name: str
    tactic: str
    match_type: str
    matched_rule: str
    event_id: str
    source_id: int
    field: str
    snippet: str


class TechniqueCount(BaseModel):
    technique_id: str
    name: str
    tactic: str
    records: int


class GradeOut(BaseModel):
    source_id: int
    source_name: str
    grade: str
    meaning: str
    origin: str
    base_reliability: float
    is_demo: bool


class GradeIn(BaseModel):
    grade: str | None  # A-F, or null to go back to the derived letter


class EntityLinkOut(BaseModel):
    observable_id: int
    obs_type: str
    value: str
    defanged_value: str
    confidence: int | None
    source_count: int
    last_seen: datetime
    is_demo: bool


class EntityDetail(BaseModel):
    id: int
    kind: str
    name: str
    aliases: list[str]
    first_seen: datetime
    last_seen: datetime
    mention_count: int
    is_demo: bool
    label: str | None = None
    indicators: list[EntityLinkOut]
    techniques: list[TechniqueCount]
