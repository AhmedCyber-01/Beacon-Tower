"""Module 5 API: exports and pushes to other tools."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from backend.api.auth import get_role, require_admin
from backend.api.routes import get_session
from backend.integrations import export, misp
from backend.processors.ioc_extractor import IocType

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])
TYPE_VALUES = {t.value for t in IocType}


@router.get("/export/observables")
def export_observables(
    format: str = Query("json", pattern="^(json|csv)$"),
    type: list[str] = Query(default=[]),
    min_confidence: int = Query(0, ge=0, le=100),
    since: datetime | None = None,
    include_demo: bool = False,
    defang: bool = False,
    limit: int = Query(5000, ge=1, le=export.MAX_ROWS),
    session: Session = Depends(get_session),
) -> Any:
    """Indicators as CSV or JSON. Demo data stays out unless ``include_demo=true``, and is
    flagged in a ``demo_data`` column when it is in."""
    wanted = {t for t in type if t in TYPE_VALUES}
    rows = export.query_observables(
        session,
        types=wanted or None,
        min_confidence=min_confidence,
        since=since,
        include_demo=include_demo,
        limit=limit,
    )
    headers = {"X-Content-Type-Options": "nosniff"}
    if format == "csv":
        headers["Content-Disposition"] = 'attachment; filename="beacon-tower-indicators.csv"'
        return StreamingResponse(
            export.to_csv(rows, defanged=defang), media_type="text/csv", headers=headers
        )
    return JSONResponse(export.to_json(rows, defanged=defang), headers=headers)


@router.post("/integrations/misp/push", dependencies=[Depends(require_admin)])
def misp_push(
    request: Request,
    confirm: bool = False,
    min_confidence: int = Query(60, ge=0, le=100),
    include_demo: bool = False,
    limit: int = Query(500, ge=1, le=misp.MAX_ATTRIBUTES),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Build a MISP event from my indicators. Without ``confirm=true`` it only shows the
    event. With it, a worker pushes the event to my MISP."""
    event = misp.build_event(
        session, min_confidence=min_confidence, include_demo=include_demo, limit=limit
    )
    count = len(event["Event"]["Attribute"])
    if not confirm:
        return {"status": "dry_run", "attributes": count, "event": event}
    settings = request.app.state.settings
    if not settings.misp_push_url or not settings.cred_misp_push_api_key.get_secret_value():
        raise HTTPException(409, "set NW_MISP_PUSH_URL and NW_CRED_MISP_PUSH_API_KEY first")
    try:
        from backend.scheduler.alert_jobs import push_misp_task

        task = push_misp_task.delay(min_confidence, include_demo, limit)
    except Exception as exc:
        raise HTTPException(503, f"could not queue the job ({type(exc).__name__})") from exc
    return {"status": "queued", "attributes": count, "task_id": task.id}


@router.post("/integrations/splunk/push", status_code=202, dependencies=[Depends(require_admin)])
def splunk_push(
    request: Request,
    min_confidence: int = Query(60, ge=0, le=100),
    include_demo: bool = False,
    limit: int = Query(200, ge=1, le=500),
) -> dict[str, Any]:
    """Send current indicators to Splunk HEC through a worker."""
    settings = request.app.state.settings
    if not settings.splunk_hec_url or not settings.cred_splunk_hec_token.get_secret_value():
        raise HTTPException(409, "set NW_SPLUNK_HEC_URL and NW_CRED_SPLUNK_HEC_TOKEN first")
    try:
        from backend.scheduler.alert_jobs import push_splunk_task

        task = push_splunk_task.delay(min_confidence, include_demo, limit)
    except Exception as exc:
        raise HTTPException(503, f"could not queue the job ({type(exc).__name__})") from exc
    return {"status": "queued", "task_id": task.id}
