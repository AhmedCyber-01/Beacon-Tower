"""Request and response models."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SourceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(min_length=1, max_length=120)
    source_type: str
    base_url: str = Field(min_length=8, max_length=2048)
    enabled: bool = False
    polling_interval: int = Field(default=3600, ge=60, le=7 * 86400)
    base_reliability: float = Field(default=0.5, ge=0, le=1)
    allowed_domains: list[str] = Field(default_factory=list, max_length=20)
    options: dict = Field(default_factory=dict)
    daily_quota: int | None = Field(default=None, ge=1)


class SourceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_name: str | None = Field(default=None, min_length=1, max_length=120)
    base_url: str | None = Field(default=None, min_length=8, max_length=2048)
    enabled: bool | None = None
    polling_interval: int | None = Field(default=None, ge=60, le=7 * 86400)
    base_reliability: float | None = Field(default=None, ge=0, le=1)
    allowed_domains: list[str] | None = Field(default=None, max_length=20)
    options: dict | None = None
    daily_quota: int | None = Field(default=None, ge=1)


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_name: str
    source_type: str
    base_url: str
    enabled: bool
    polling_interval: int
    authentication_method: str
    last_successful_run: datetime | None
    reliability_rating: float
    base_reliability: float
    is_demo: bool
    allowed_domains: list[str]
    options: dict
    daily_quota: int | None
    health: str
    consecutive_failures: int
    last_error_type: str | None
    last_error_message: str | None
    last_attempt_at: datetime | None
    next_allowed_at: datetime | None


class RecordSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    source_id: int
    source_name: str
    title: str
    description: str
    published_at: datetime | None
    collected_at: datetime
    source_url: str
    content_hash: str
    content_type: str
    tags: list[str]
    extraction_status: str
    duplicate_of: str | None
    claim_status: str
    is_demo: bool = False  # True means DEMO DATA


class RecordDetail(RecordSummary):
    content: str
    external_id: str
    revision: int
    seen_count: int
    last_seen_at: datetime


class Attribution(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    source_id: int
    source_name: str
    source_url: str
    collected_at: datetime
    last_seen_at: datetime


class RecordWithAttribution(RecordDetail):
    attributions: list[Attribution]


class RecordPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[RecordSummary]


class ReviewCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["confirmed", "refuted", "inconclusive"]
    analyst: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=4000)


class ReliabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source_id: int
    computed_at: datetime
    rating: float
    historical_accuracy: float | None
    availability: float | None
    duplicate_rate: float | None
    freshness: float | None
    confirmed_findings: int
    refuted_findings: int
    runs_sampled: int
    last_successful_run: datetime | None


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_id: int
    status: str
    trigger: str
    attempt: int
    started_at: datetime
    finished_at: datetime | None
    fetched_count: int
    new_count: int
    updated_count: int
    unchanged_count: int
    duplicate_count: int
    rejected_count: int
    http_requests: int
    error_type: str | None
    error_message: str | None


class ErrorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_id: int
    run_id: int | None
    occurred_at: datetime
    error_type: str
    message: str
    item_ref: str | None
    retryable: bool
