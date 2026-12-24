"""Module 2 API: observables, entities, enrichment status and STIX export."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.api import pipeline_schemas as out
from backend.api.auth import get_role, require_admin
from backend.api.routes import get_session
from backend.database.models import (
    Entity,
    EntityMention,
    Observable,
    ObservableSighting,
    Source,
)
from backend.enrichment.providers import provider_report
from backend.processors.ioc_extractor import IocType
from backend.security.sanitizer import defang
from backend.stix.exporter import STIX_MEDIA_TYPE, build_bundle

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])
TYPE_PATTERN = "^(" + "|".join(t.value for t in IocType) + ")$"


def _sources_for(session: Session, observable_ids: list[int]) -> dict[int, list[str]]:
    if not observable_ids:
        return {}
    rows = session.execute(
        select(ObservableSighting.observable_id, Source.source_name)
        .join(Source, Source.id == ObservableSighting.source_id)
        .where(ObservableSighting.observable_id.in_(observable_ids))
        .distinct()
    )
    names: dict[int, list[str]] = {}
    for observable_id, name in rows:
        names.setdefault(observable_id, []).append(name)
    return {key: sorted(value) for key, value in names.items()}


def _summary(obs: Observable, sources: list[str]) -> dict:
    return {
        "id": obs.id,
        "type": obs.obs_type,
        "value": obs.value,
        "defanged_value": (
            defang(obs.value) if obs.obs_type in ("url", "domain", "ipv4", "ipv6") else obs.value
        ),
        "first_seen": obs.first_seen,
        "last_seen": obs.last_seen,
        "source_count": obs.source_count,
        "sighting_count": obs.sighting_count,
        "sources": sources,
        "is_demo": obs.is_demo,
        "label": out.DEMO_NOTE if obs.is_demo else None,
        "confidence": obs.confidence,
        "scored_at": obs.scored_at,
    }


def _exploited_since(session: Session, ids: list[int]) -> dict[int, datetime]:
    """When CISA listed each CVE as exploited. Demo data never counts."""
    if not ids:
        return {}
    rows = session.execute(
        select(ObservableSighting.observable_id, func.min(ObservableSighting.seen_at))
        .join(Source, Source.id == ObservableSighting.source_id)
        .where(
            ObservableSighting.observable_id.in_(ids),
            Source.source_type == "cisa_kev",
            Source.is_demo.is_(False),
        )
        .group_by(ObservableSighting.observable_id)
    )
    return {row[0]: row[1] for row in rows}


@router.get("/observables", response_model=out.ObservablePage)
def list_observables(
    type: str | None = Query(None, pattern=TYPE_PATTERN),
    q: str | None = Query(None, max_length=200),
    min_sources: int = Query(1, ge=1, le=100),
    min_confidence: int = Query(0, ge=0, le=100),
    sort: str = Query("recent", pattern="^(recent|confidence)$"),
    include_demo: bool = True,
    since: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    filters = [Observable.source_count >= min_sources]
    if type:
        filters.append(Observable.obs_type == type)
    if q:
        filters.append(Observable.value.icontains(q.strip().lower(), autoescape=True))
    if min_confidence:
        filters.append(Observable.confidence >= min_confidence)
    if not include_demo:
        filters.append(Observable.is_demo.is_(False))
    if since:
        filters.append(Observable.last_seen >= since)
    order = (
        [Observable.confidence.desc(), Observable.last_seen.desc(), Observable.id]
        if sort == "confidence"
        else [Observable.last_seen.desc(), Observable.id]
    )
    total = session.scalar(select(func.count()).select_from(Observable).where(*filters))
    rows = list(
        session.scalars(
            select(Observable).where(*filters).order_by(*order).limit(limit).offset(offset)
        )
    )
    sources = _sources_for(session, [o.id for o in rows])
    listed = _exploited_since(session, [o.id for o in rows])
    items = [
        {**_summary(o, sources.get(o.id, [])), "exploited_since": listed.get(o.id)} for o in rows
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/observables/{observable_id}", response_model=out.ObservableDetail)
def get_observable(observable_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    obs = session.get(Observable, observable_id)
    if obs is None:
        raise HTTPException(404, "observable not found")
    rows = session.execute(
        select(ObservableSighting, Source.source_name)
        .join(Source, Source.id == ObservableSighting.source_id)
        .where(ObservableSighting.observable_id == obs.id)
        .order_by(ObservableSighting.seen_at)
        .limit(500)
    ).all()
    sightings = [
        {
            **{
                c: getattr(s, c)
                for c in (
                    "event_id",
                    "source_id",
                    "field",
                    "start",
                    "end",
                    "snippet",
                    "was_defanged",
                    "seen_at",
                )
            },
            "source_name": name,
        }
        for s, name in rows
    ]
    data = _summary(obs, sorted({s["source_name"] for s in sightings}))
    data["exploited_since"] = _exploited_since(session, [obs.id]).get(obs.id)
    data["sightings"] = sightings
    data["enrichments"] = list(obs.enrichments)
    return data


@router.get("/entities", response_model=list[out.EntityOut])
def list_entities(
    kind: str | None = Query(None, pattern="^(malware|threat-actor|campaign)$"),
    limit: int = Query(100, ge=1, le=500),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    query = (
        select(Entity, func.count(EntityMention.id))
        .outerjoin(EntityMention, EntityMention.entity_id == Entity.id)
        .group_by(Entity.id)
        .order_by(func.count(EntityMention.id).desc(), Entity.name)
        .limit(limit)
    )
    if kind:
        query = query.where(Entity.kind == kind)
    return [
        {
            **{
                c: getattr(e, c)
                for c in ("id", "kind", "name", "aliases", "first_seen", "last_seen", "is_demo")
            },
            "mention_count": count,
        }
        for e, count in session.execute(query)
    ]


@router.get("/enrichment/providers", response_model=list[out.ProviderStatus])
def enrichment_providers(request: Request) -> list[dict[str, Any]]:
    return provider_report(request.app.state.settings)


@router.get("/stix/bundle")
def stix_bundle(
    include_demo: bool = False,
    since: datetime | None = None,
    type: list[str] = Query(default=[], description="indicator types to include"),
    limit: int = Query(1000, ge=1, le=5000),
    session: Session = Depends(get_session),
) -> JSONResponse:
    wanted = {t for t in type if t in {i.value for i in IocType}}
    bundle = build_bundle(
        session, include_demo=include_demo, since=since, types=wanted or None, limit=limit
    )
    return JSONResponse(bundle, media_type=STIX_MEDIA_TYPE)


@router.post("/pipeline/run", status_code=202, dependencies=[Depends(require_admin)])
def run_pipeline(request: Request) -> dict[str, Any]:
    """Queue extraction and enrichment now instead of waiting for the next beat tick."""
    try:
        from backend.scheduler.pipeline_jobs import (
            enrich_pending_task,
            extract_pending_task,
            score_pending_task,
        )

        ids = [
            extract_pending_task.delay().id,
            enrich_pending_task.delay().id,
            score_pending_task.delay().id,
        ]
    except Exception as exc:  # broker unavailable
        raise HTTPException(503, f"could not queue the jobs ({type(exc).__name__})") from exc
    return {"status": "queued", "task_ids": ids}
