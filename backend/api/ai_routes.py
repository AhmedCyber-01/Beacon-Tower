"""Module 4 API: ask a model about a record, and see what it was asked and what it said."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.ai import service
from backend.ai.providers import make_provider
from backend.api.auth import get_role, require_admin
from backend.api.routes import get_session
from backend.database.models import IntelligenceRecord

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])


class AnalysisOut(BaseModel):
    id: int | None
    event_id: str
    kind: str
    status: str  # ok | invalid | error | disabled
    method: str  # llm | extractive
    degraded: bool
    cached: bool = False
    provider: str
    model: str
    result: dict[str, Any]
    error: str | None
    notice: str
    input_tokens: int | None
    output_tokens: int | None
    latency_ms: int | None
    created_at: datetime | None
    is_demo: bool
    label: str | None = None


class AiStatus(BaseModel):
    enabled: bool
    provider: str
    model: str | None
    reason_off: str | None
    sends_data_off_machine: bool


def _record(session: Session, event_id: str) -> IntelligenceRecord:
    record = session.get(IntelligenceRecord, event_id)
    if record is None:
        raise HTTPException(404, "record not found")
    return record


def _run(
    request: Request, session: Session, event_id: str, kind: str, refresh: bool
) -> dict[str, Any]:
    record = _record(session, event_id)
    result = service.analyse(session, request.app.state.settings, record, kind, refresh=refresh)
    session.commit()
    return result


@router.get("/ai/status", response_model=AiStatus)
def ai_status(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    provider, reason = make_provider(settings)
    return {
        "enabled": provider is not None,
        "provider": settings.llm_provider or "none",
        "model": provider.model if provider else None,
        "reason_off": reason,
        "sends_data_off_machine": bool(provider and provider.sends_data_off_machine),
    }


@router.post(
    "/records/{event_id}/summary",
    response_model=AnalysisOut,
    dependencies=[Depends(require_admin)],
)
def summarise(
    event_id: str,
    request: Request,
    refresh: bool = False,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Send one collected report to the configured model and return a short summary.

    With no model configured, or if the model fails, the answer is a plain extract with
    ``degraded: true`` instead of an error.
    """
    return _run(request, session, event_id, "summary", refresh)


@router.post(
    "/records/{event_id}/attack-suggestions",
    response_model=AnalysisOut,
    dependencies=[Depends(require_admin)],
)
def suggest_techniques(
    event_id: str,
    request: Request,
    refresh: bool = False,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Techniques the model thinks the report describes. Only suggestions whose quoted
    evidence is really in the report survive, and none are applied automatically."""
    return _run(request, session, event_id, "attack_suggestions", refresh)


@router.get("/records/{event_id}/analyses", response_model=list[AnalysisOut])
def analyses(event_id: str, session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    record = _record(session, event_id)
    return [service.present(row, cached=False) for row in service.history(session, record.event_id)]
