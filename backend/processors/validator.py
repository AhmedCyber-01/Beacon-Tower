"""Schema validation for normalised intelligence records."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from backend.security.sanitizer import safe_http_url
from backend.utils import utcnow


class RecordValidationError(ValueError):
    pass


class IntelligenceEvent(BaseModel):
    """The common intelligence schema."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    source_id: int = Field(gt=0)
    source_name: str = Field(min_length=1, max_length=120)
    external_id: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(max_length=5_000)
    content: str = Field(min_length=1, max_length=200_000)
    published_at: datetime | None
    collected_at: datetime
    source_url: str = Field(max_length=2048)
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    content_type: Literal["json", "rss", "html", "text"]
    tags: list[str] = Field(max_length=50)
    extraction_status: Literal["complete", "partial", "truncated"]

    @field_validator("event_id")
    @classmethod
    def _uuid(cls, value: str) -> str:
        UUID(value)
        return value

    @field_validator("source_url")
    @classmethod
    def _url(cls, value: str) -> str:
        if safe_http_url(value) is None:
            raise ValueError("source_url must be an http(s) URL without credentials")
        return value

    @field_validator("collected_at", "published_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("timestamps must be timezone aware")
        return value


def validate_record(data: dict) -> IntelligenceEvent:
    if data.get("published_at") and data["published_at"] > utcnow() + timedelta(days=2):
        data = {**data, "published_at": None, "extraction_status": "partial"}
    try:
        return IntelligenceEvent(**data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise RecordValidationError(problems) from exc
