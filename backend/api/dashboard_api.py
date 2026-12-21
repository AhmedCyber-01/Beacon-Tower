"""Read-only endpoints for the bundled dashboard: no login, no API key.

Only GET routes live here, and they only return what the dashboard shows (counts, source
health, indicators with their scores and evidence, actors, links and plain-text records).
Raw bytes, source settings, reviews, model calls and every write action stay behind the API
keys under /api/v1. Everything from a demo source carries ``is_demo`` so the page can badge it.
Compose binds the port to 127.0.0.1. Set NW_DASHBOARD_OPEN_READ=false to switch
these routes off, for example before exposing the API anywhere else.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.api import pipeline_routes, schemas, scoring_routes
from backend.api import pipeline_schemas as out
from backend.api import scoring_schemas as scored
from backend.api.routes import get_session, list_records
from backend.database.models import Entity, EntityLink, Observable
from backend.security.sanitizer import defang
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


TYPE_PATTERN = pipeline_routes.TYPE_PATTERN
DEFANG_TYPES = ("url", "domain", "ipv4", "ipv6")


@router.get("/observables", response_model=out.ObservablePage)
def observables(
    type: str | None = Query(None, pattern=TYPE_PATTERN),
    q: str | None = Query(None, max_length=200),
    min_confidence: int = Query(0, ge=0, le=100),
    sort: str = Query("confidence", pattern="^(recent|confidence)$"),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    return pipeline_routes.list_observables(
        type=type, q=q, min_sources=1, min_confidence=min_confidence, sort=sort,
        include_demo=True, since=None, limit=limit, offset=offset, session=session,
    )  # fmt: skip


@router.get("/observables/{observable_id}")
def observable_detail(
    observable_id: int, session: Session = Depends(get_session)
) -> dict[str, Any]:
    """One indicator with its evidence, score breakdown, links and ATT&CK techniques."""
    base = out.ObservableDetail.model_validate(
        pipeline_routes.get_observable(observable_id, session)
    ).model_dump(mode="json")
    base["score"] = scored.ScoreDetail.model_validate(
        scoring_routes.get_score(observable_id, 20, session)
    ).model_dump(mode="json")
    base["links"] = [
        scored.LinkOut.model_validate(x).model_dump(mode="json")
        for x in scoring_routes.get_links(observable_id, session)
    ]
    base["attack"] = [
        scored.AttackOut.model_validate(x).model_dump(mode="json")
        for x in scoring_routes.get_attack(observable_id, session)
    ]
    return base


@router.get("/entities", response_model=list[out.EntityOut])
def entities(
    kind: str | None = Query(None, pattern="^(malware|threat-actor|campaign)$"),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    return pipeline_routes.list_entities(kind=kind, limit=200, session=session)


@router.get("/entities/{entity_id}", response_model=scored.EntityDetail)
def entity_page(entity_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    return scoring_routes.entity_detail(entity_id, session)


@router.get("/attack")
def attack(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    return scoring_routes.attack_techniques(include_demo=True, session=session)


def _label(obs: Observable) -> str:
    return defang(obs.value) if obs.obs_type in DEFANG_TYPES else obs.value


@router.get("/graph")
def graph(
    entities_limit: int = Query(12, ge=1, le=30),
    links_limit: int = Query(120, ge=1, le=300),
    entity_id: int | None = Query(None, ge=1),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Nodes and edges for the graph view: entities, the indicators linked to them, and CVEs.

    An edge exists only where 2+ independent sources agreed (see Module 3), and each carries
    the number of sources so the page can show how strong it is.
    """
    if entity_id is not None:
        wanted = [entity_id]
    else:
        wanted = [
            int(row[0])
            for row in session.execute(
                select(EntityLink.entity_id)
                .where(EntityLink.entity_id.is_not(None))
                .group_by(EntityLink.entity_id)
                .order_by(func.count().desc())
                .limit(entities_limit)
            )
            if row[0] is not None
        ]
    links = list(
        session.scalars(
            select(EntityLink)
            .where(EntityLink.entity_id.in_(wanted or [0]))
            .order_by(EntityLink.source_count.desc(), EntityLink.id)
            .limit(links_limit)
        )
    )
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for entity in session.scalars(select(Entity).where(Entity.id.in_(wanted or [0]))):
        nodes[f"e{entity.id}"] = {
            "id": f"e{entity.id}", "kind": entity.kind, "label": entity.name,
            "is_demo": entity.is_demo, "ref": entity.id,
        }  # fmt: skip
    for link in links:
        obs = session.get(Observable, link.observable_id)
        if obs is None:
            continue
        oid = f"o{obs.id}"
        nodes.setdefault(
            oid,
            {
                "id": oid, "kind": obs.obs_type, "label": _label(obs), "is_demo": obs.is_demo,
                "ref": obs.id, "confidence": obs.confidence,
            },
        )  # fmt: skip
        edges.append(
            {
                "source": f"e{link.entity_id}", "target": oid,
                "sources": link.source_count, "expired": link.valid_to is not None,
            }
        )  # fmt: skip
    return {"nodes": list(nodes.values()), "edges": edges}
