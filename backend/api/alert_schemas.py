"""Request and response models for watchlists, alerts and integrations."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from backend.alerting.channels import CHANNEL_NAMES
from backend.alerting.matching import MATCH_TYPES, normalise_entry


class EntryIn(BaseModel):
    match_type: Literal["value", "domain", "cidr", "entity"]
    value: str = Field(min_length=1, max_length=300)

    @field_validator("value")
    @classmethod
    def _valid(cls, value: str, info: Any) -> str:
        match_type = info.data.get("match_type")
        if match_type in MATCH_TYPES:
            try:
                return normalise_entry(match_type, value)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
        return value


class WatchlistIn(BaseModel):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[\w .\-]+$")
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    min_confidence: int = Field(default=0, ge=0, le=100)
    channels: list[str] = Field(default_factory=list, max_length=len(CHANNEL_NAMES))
    entries: list[EntryIn] = Field(default_factory=list, max_length=500)

    @field_validator("channels")
    @classmethod
    def _known(cls, channels: list[str]) -> list[str]:
        bad = [c for c in channels if c not in CHANNEL_NAMES]
        if bad:
            raise ValueError(f"unknown channel(s): {', '.join(bad)}")
        return sorted(set(channels))


class EntryOut(BaseModel):
    match_type: str
    value: str


class WatchlistOut(BaseModel):
    id: int
    name: str
    description: str
    enabled: bool
    min_confidence: int
    channels: list[str]
    entries: list[EntryOut]
    created_at: datetime


class DeliveryOut(BaseModel):
    channel: str
    status: str
    attempts: int
    error: str | None
    sent_at: datetime | None
    next_attempt_at: datetime


class AlertOut(BaseModel):
    id: int
    watchlist: str
    observable_id: int
    obs_type: str
    value: str  # defanged where it matters
    matched_on: str
    confidence: int | None
    match_count: int
    first_matched_at: datetime
    last_matched_at: datetime
    last_notified_at: datetime | None
    deliveries: list[DeliveryOut]
    is_demo: bool
    label: str | None = None


class ChannelStatus(BaseModel):
    channel: str
    configured: bool
    problem: str | None


class IntegrationStatus(BaseModel):
    channels: list[ChannelStatus]
    misp_push_configured: bool
    splunk_hec_configured: bool
    taxii_root: str


class RunOut(BaseModel):
    id: int
    kind: str
    status: str
    item_count: int
    detail: str
    include_demo: bool
    started_at: datetime
    finished_at: datetime | None
