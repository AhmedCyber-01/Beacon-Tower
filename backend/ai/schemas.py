"""What a model is allowed to hand back. Anything else is rejected."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SummaryOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    summary: str = Field(min_length=1, max_length=900)
    key_points: list[str] = Field(default_factory=list, max_length=5)
    # The model's own guess. It is shown as an opinion and never feeds the confidence score.
    severity: Literal["low", "medium", "high", "unknown"] = "unknown"
    caveats: str = Field(default="", max_length=300)


class TechniqueSuggestion(BaseModel):
    model_config = ConfigDict(extra="ignore")

    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    evidence: str = Field(min_length=4, max_length=300)


class TechniqueSuggestionsOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    suggestions: list[TechniqueSuggestion] = Field(default_factory=list, max_length=10)


SCHEMAS: dict[str, type[BaseModel]] = {
    "summary": SummaryOut,
    "attack_suggestions": TechniqueSuggestionsOut,
}
