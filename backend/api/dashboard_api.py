"""Read-only endpoints for the bundled dashboard: no login, no API key.

Only two GET routes live here and they only return what the dashboard shows
(counts, source health and normalised plain-text records). Raw bytes, source
settings, reviews and every write action stay behind the API keys under /api/v1.
Compose binds the port to 127.0.0.1. Set NW_DASHBOARD_OPEN_READ=false to switch
these routes off, for example before exposing the API anywhere else.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from backend.api import schemas
from backend.api.routes import get_session, list_records
from backend.services.monitoring import dashboard_summary


def _open_read_enabled(request: Request) -> None:
    if not request.app.state.settings.dashboard_open_read:
        raise HTTPException(status_code=404, detail="not found")


router = APIRouter(prefix="/dashboard-api", dependencies=[Depends(_open_read_enabled)])


@router.get("/summary")
def summary(session: Session = Depends(get_session)) -> dict:
    return dashboard_summary(session)


@router.get("/records", response_model=schemas.RecordPage)
def records(
    limit: int = Query(15, ge=1, le=50), session: Session = Depends(get_session)
) -> dict[str, Any]:
    return list_records(
        source_id=None,
        q=None,
        tag=None,
        include_duplicates=False,
        limit=limit,
        offset=0,
        session=session,
    )
