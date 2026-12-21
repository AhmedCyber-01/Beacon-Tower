"""Module 5 API: watchlists and alerts."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.alerting.channels import CHANNEL_NAMES, channel_report
from backend.api import alert_schemas as s
from backend.api.auth import get_role, require_admin
from backend.api.routes import get_session
from backend.database.models import Alert, IntegrationRun, Watchlist, WatchlistEntry
from backend.security.sanitizer import defang

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])
DEFANGED_TYPES = {"url", "domain", "ipv4", "ipv6", "email"}


def _watchlist(session: Session, watchlist_id: int) -> Watchlist:
    watchlist = session.get(Watchlist, watchlist_id)
    if watchlist is None:
        raise HTTPException(404, "watchlist not found")
    return watchlist


def _out(w: Watchlist) -> dict[str, Any]:
    return {
        "id": w.id,
        "name": w.name,
        "description": w.description,
        "enabled": w.enabled,
        "min_confidence": w.min_confidence,
        "channels": w.channels,
        "entries": [{"match_type": e.match_type, "value": e.value} for e in w.entries],
        "created_at": w.created_at,
    }


def _fill(watchlist: Watchlist, body: s.WatchlistIn) -> None:
    watchlist.name = body.name
    watchlist.description = body.description
    watchlist.enabled = body.enabled
    watchlist.min_confidence = body.min_confidence
    watchlist.channels = body.channels
    seen: set[tuple[str, str]] = set()
    watchlist.entries.clear()
    for entry in body.entries:
        key = (entry.match_type, entry.value)
        if key not in seen:
            seen.add(key)
            watchlist.entries.append(WatchlistEntry(match_type=key[0], value=key[1]))


@router.get("/watchlists", response_model=list[s.WatchlistOut])
def list_watchlists(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    return [_out(w) for w in session.scalars(select(Watchlist).order_by(Watchlist.name))]


@router.post(
    "/watchlists",
    response_model=s.WatchlistOut,
    status_code=201,
    dependencies=[Depends(require_admin)],
)
def create_watchlist(
    body: s.WatchlistIn, session: Session = Depends(get_session)
) -> dict[str, Any]:
    watchlist = Watchlist()
    _fill(watchlist, body)
    session.add(watchlist)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(409, "a watchlist with that name already exists") from exc
    return _out(watchlist)


@router.get("/watchlists/{watchlist_id}", response_model=s.WatchlistOut)
def get_watchlist(watchlist_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _out(_watchlist(session, watchlist_id))


@router.put(
    "/watchlists/{watchlist_id}",
    response_model=s.WatchlistOut,
    dependencies=[Depends(require_admin)],
)
def update_watchlist(
    watchlist_id: int, body: s.WatchlistIn, session: Session = Depends(get_session)
) -> dict[str, Any]:
    watchlist = _watchlist(session, watchlist_id)
    _fill(watchlist, body)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(409, "a watchlist with that name already exists") from exc
    return _out(watchlist)


@router.delete("/watchlists/{watchlist_id}", status_code=204, dependencies=[Depends(require_admin)])
def delete_watchlist(watchlist_id: int, session: Session = Depends(get_session)) -> None:
    session.delete(_watchlist(session, watchlist_id))
    session.commit()


def _alert_out(alert: Alert) -> dict[str, Any]:
    obs = alert.observable
    return {
        "id": alert.id,
        "watchlist": alert.watchlist.name,
        "observable_id": obs.id,
        "obs_type": obs.obs_type,
        "value": defang(obs.value) if obs.obs_type in DEFANGED_TYPES else obs.value,
        "matched_on": alert.matched_on,
        "confidence": alert.confidence,
        "match_count": alert.match_count,
        "first_matched_at": alert.first_matched_at,
        "last_matched_at": alert.last_matched_at,
        "last_notified_at": alert.last_notified_at,
        "deliveries": [
            {
                "channel": d.channel,
                "status": d.status,
                "attempts": d.attempts,
                "error": d.error,
                "sent_at": d.sent_at,
                "next_attempt_at": d.next_attempt_at,
            }
            for d in alert.deliveries
        ],
        "is_demo": alert.is_demo,
        "label": "DEMO DATA" if alert.is_demo else None,
    }


@router.get("/alerts", response_model=list[s.AlertOut])
def list_alerts(
    watchlist_id: int | None = None,
    include_demo: bool = True,
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    query = select(Alert).order_by(Alert.last_matched_at.desc(), Alert.id.desc()).limit(limit)
    if watchlist_id is not None:
        query = query.where(Alert.watchlist_id == watchlist_id)
    if not include_demo:
        query = query.where(Alert.is_demo.is_(False))
    return [_alert_out(a) for a in session.scalars(query)]


@router.get("/alerts/{alert_id}", response_model=s.AlertOut)
def get_alert(alert_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "alert not found")
    return _alert_out(alert)


@router.post("/alerts/evaluate", status_code=202, dependencies=[Depends(require_admin)])
def evaluate_now() -> dict[str, Any]:
    """Match watchlists and deliver now instead of waiting for the next beat tick."""
    try:
        from backend.scheduler.alert_jobs import evaluate_alerts_task

        return {"status": "queued", "task_id": evaluate_alerts_task.delay().id}
    except Exception as exc:  # broker unavailable
        raise HTTPException(503, f"could not queue the job ({type(exc).__name__})") from exc


@router.get("/integrations/status", response_model=s.IntegrationStatus)
def integration_status(request: Request, session: Session = Depends(get_session)) -> dict[str, Any]:
    """Which channels are set up. Only workers hold the secrets, so a worker writes its list to
    the database when it starts and this reads it, along with anything this process can see."""
    settings = request.app.state.settings
    published = session.scalar(
        select(IntegrationRun.detail)
        .where(IntegrationRun.kind == "channels")
        .order_by(IntegrationRun.id.desc())
        .limit(1)
    )
    from_worker = set((published or "").split(",")) - {""}
    channels = [
        {**row, "configured": bool(row["configured"]) or row["channel"] in from_worker}
        for row in channel_report(settings)
    ]
    return {
        "channels": channels,
        "misp_push_configured": bool(settings.misp_push_url),
        "splunk_hec_configured": "splunk" in from_worker
        or bool(settings.splunk_hec_url and settings.cred_splunk_hec_token.get_secret_value()),
        "taxii_root": "/taxii2/",
    }


@router.post("/integrations/test/{channel}", status_code=202, dependencies=[Depends(require_admin)])
def test_channel(channel: str) -> dict[str, Any]:
    """Queue one clearly labelled test message through a channel."""
    if channel not in CHANNEL_NAMES:
        raise HTTPException(404, f"channel must be one of {', '.join(CHANNEL_NAMES)}")
    try:
        from backend.scheduler.alert_jobs import test_channel_task

        return {"status": "queued", "task_id": test_channel_task.delay(channel).id}
    except Exception as exc:
        raise HTTPException(503, f"could not queue the job ({type(exc).__name__})") from exc


@router.get("/integrations/runs", response_model=list[s.RunOut])
def integration_runs(
    limit: int = Query(20, ge=1, le=100), session: Session = Depends(get_session)
) -> list[IntegrationRun]:
    return list(
        session.scalars(select(IntegrationRun).order_by(IntegrationRun.id.desc()).limit(limit))
    )
