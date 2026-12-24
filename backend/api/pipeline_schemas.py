"""Response models for observables, enrichment and pipeline status."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

DEMO_NOTE = "DEMO DATA"


class EnrichmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    status: str
    data: dict[str, Any]
    error: str | None
    fetched_at: datetime
    expires_at: datetime


class SightingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    source_id: int
    source_name: str
    field: str
    start: int
    end: int
    snippet: str
    was_defanged: bool
    seen_at: datetime


class ObservableOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    value: str
    defanged_value: str
    first_seen: datetime
    last_seen: datetime
    source_count: int
    sighting_count: int
    sources: list[str]
    is_demo: bool  # True means DEMO DATA
    label: str | None = None
    confidence: int | None = None  # 0-100, see /observables/{id}/score for the working
    scored_at: datetime | None = None
    exploited_since: datetime | None = None  # the day CISA put this CVE on its KEV list


class ObservableDetail(ObservableOut):
    sightings: list[SightingOut]
    enrichments: list[EnrichmentOut]


class ObservablePage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ObservableOut]


class EntityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    name: str
    aliases: list[str]
    first_seen: datetime
    last_seen: datetime
    mention_count: int
    is_demo: bool


class ProviderStatus(BaseModel):
    provider: str
    enabled: bool
    skipped_because: str | None
    types: list[str]
    sends_data_off_machine: bool
