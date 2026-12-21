"""Module 3 API: scores and their working, links, ATT&CK techniques and source grades."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.api import scoring_schemas as out
from backend.api.auth import get_role, require_admin
from backend.api.routes import get_session
from backend.database.models import (
    AttackMapping,
    Entity,
    EntityLink,
    EntityMention,
    Observable,
    ObservableSighting,
    ScoreBreakdown,
    Source,
)
from backend.scoring.attack import load_techniques
from backend.scoring.grades import GRADE_MEANING, GRADES, source_grade
from backend.security.sanitizer import defang

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])
DEFANG_TYPES = ("url", "domain", "ipv4", "ipv6")


def _observable(session: Session, observable_id: int) -> Observable:
    obs = session.get(Observable, observable_id)
    if obs is None:
        raise HTTPException(404, "observable not found")
    return obs


def _technique_info(technique_id: str) -> tuple[str, str]:
    technique = load_techniques().get(technique_id)
    return (technique.name, technique.tactic) if technique else (technique_id, "unknown")


@router.get("/observables/{observable_id}/score", response_model=out.ScoreDetail)
def get_score(
    observable_id: int,
    history: int = Query(20, ge=0, le=50),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    obs = _observable(session, observable_id)
    rows = list(
        session.scalars(
            select(ScoreBreakdown)
            .where(ScoreBreakdown.observable_id == obs.id)
            .order_by(ScoreBreakdown.id.desc())
            .limit(max(history, 1))
        )
    )
    latest = rows[0] if rows else None
    return {
        "observable_id": obs.id,
        "score": obs.confidence,
        "scored_at": obs.scored_at,
        "formula_version": latest.formula_version if latest else None,
        "components": latest.components if latest else {},
        "is_demo": obs.is_demo,
        "label": out.DEMO_NOTE if obs.is_demo else None,
        "history": [
            {"score": r.score, "computed_at": r.computed_at, "formula_version": r.formula_version}
            for r in rows[:history]
        ],
    }


@router.get("/observables/{observable_id}/links", response_model=list[out.LinkOut])
def get_links(observable_id: int, session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    obs = _observable(session, observable_id)
    names = {s.id: s.source_name for s in session.scalars(select(Source))}
    links = list(
        session.scalars(
            select(EntityLink)
            .where(EntityLink.observable_id == obs.id)
            .order_by(EntityLink.source_count.desc(), EntityLink.id)
        )
    )
    result = []
    for link in links:
        if link.entity_id is not None:
            entity = session.get(Entity, link.entity_id)
            target_id, target_type, target_name = (
                link.entity_id,
                "entity",
                entity.name if entity else "?",
            )
        else:
            target = session.get(Observable, link.target_observable_id)
            target_id, target_type = link.target_observable_id or 0, "observable"
            target_name = target.value if target else "?"
        result.append(
            {
                "id": link.id,
                "kind": link.target_kind,
                "relation": link.relation,
                "target_id": target_id,
                "target_type": target_type,
                "target_name": target_name,
                "source_count": link.source_count,
                "source_ids": link.source_ids,
                "valid_from": link.valid_from,
                "last_seen": link.last_seen,
                "valid_to": link.valid_to,
                "evidence": [
                    {**e, "source_name": names.get(e.get("source_id"))} for e in link.evidence
                ],
                "is_demo": link.is_demo,
                "label": out.DEMO_NOTE if link.is_demo else None,
            }
        )
    return result


def _attack_rows(session: Session, event_ids: list[str]) -> list[dict[str, Any]]:
    if not event_ids:
        return []
    rows = session.scalars(
        select(AttackMapping)
        .where(AttackMapping.event_id.in_(event_ids))
        .order_by(AttackMapping.technique_id, AttackMapping.id)
    )
    result = []
    for row in rows:
        name, tactic = _technique_info(row.technique_id)
        result.append(
            {
                "technique_id": row.technique_id,
                "name": name,
                "tactic": tactic,
                "match_type": row.match_type,
                "matched_rule": row.matched_rule,
                "event_id": row.event_id,
                "source_id": row.source_id,
                "field": row.field,
                "snippet": row.snippet,
            }
        )
    return result


@router.get("/observables/{observable_id}/attack", response_model=list[out.AttackOut])
def get_attack(observable_id: int, session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    """Techniques supported by the records that reported this indicator, with the evidence."""
    obs = _observable(session, observable_id)
    events = list(
        session.scalars(
            select(ObservableSighting.event_id).where(ObservableSighting.observable_id == obs.id)
        )
    )
    return _attack_rows(session, sorted(set(events)))


@router.get("/attack/techniques", response_model=list[out.TechniqueCount])
def attack_techniques(
    include_demo: bool = True, session: Session = Depends(get_session)
) -> list[dict[str, Any]]:
    query = (
        select(AttackMapping.technique_id, func.count(func.distinct(AttackMapping.event_id)))
        .group_by(AttackMapping.technique_id)
        .order_by(
            func.count(func.distinct(AttackMapping.event_id)).desc(), AttackMapping.technique_id
        )
    )
    if not include_demo:
        query = query.join(Source, Source.id == AttackMapping.source_id).where(
            Source.is_demo.is_(False)
        )
    result = []
    for technique_id, count in session.execute(query):
        name, tactic = _technique_info(technique_id)
        result.append(
            {"technique_id": technique_id, "name": name, "tactic": tactic, "records": count}
        )
    return result


@router.get("/entities/{entity_id}", response_model=out.EntityDetail)
def entity_detail(entity_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    """One actor, malware family or campaign with the indicators linked to it."""
    entity = session.get(Entity, entity_id)
    if entity is None:
        raise HTTPException(404, "entity not found")
    mentions = list(
        session.scalars(select(EntityMention.event_id).where(EntityMention.entity_id == entity.id))
    )
    rows = session.execute(
        select(EntityLink, Observable)
        .join(Observable, Observable.id == EntityLink.observable_id)
        .where(EntityLink.entity_id == entity.id)
        .order_by(Observable.confidence.desc(), Observable.id)
        .limit(200)
    ).all()
    indicators = [
        {
            "observable_id": o.id,
            "obs_type": o.obs_type,
            "value": o.value,
            "defanged_value": defang(o.value) if o.obs_type in DEFANG_TYPES else o.value,
            "confidence": o.confidence,
            "source_count": link.source_count,
            "last_seen": link.last_seen,
            "is_demo": link.is_demo,
        }
        for link, o in rows
    ]
    techniques: dict[str, set[str]] = {}
    for row in _attack_rows(session, sorted(set(mentions))):
        techniques.setdefault(row["technique_id"], set()).add(row["event_id"])
    return {
        "id": entity.id,
        "kind": entity.kind,
        "name": entity.name,
        "aliases": entity.aliases,
        "first_seen": entity.first_seen,
        "last_seen": entity.last_seen,
        "mention_count": len(set(mentions)),  # records, not fields
        "is_demo": entity.is_demo,
        "label": out.DEMO_NOTE if entity.is_demo else None,
        "indicators": indicators,
        "techniques": [
            {
                "technique_id": tid,
                "name": _technique_info(tid)[0],
                "tactic": _technique_info(tid)[1],
                "records": len(events),
            }
            for tid, events in sorted(techniques.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        ],
    }


def _grade_row(source: Source) -> dict[str, Any]:
    letter, origin = source_grade(source)
    return {
        "source_id": source.id,
        "source_name": source.source_name,
        "grade": letter,
        "meaning": GRADE_MEANING[letter],
        "origin": origin,
        "base_reliability": source.base_reliability,
        "is_demo": source.is_demo,
    }


@router.get("/source-grades", response_model=list[out.GradeOut])
def list_grades(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    return [_grade_row(s) for s in session.scalars(select(Source).order_by(Source.id))]


@router.put(
    "/sources/{source_id}/grade",
    response_model=out.GradeOut,
    dependencies=[Depends(require_admin)],
)
def set_grade(
    source_id: int, body: out.GradeIn, session: Session = Depends(get_session)
) -> dict[str, Any]:
    source = session.get(Source, source_id)
    if source is None:
        raise HTTPException(404, "source not found")
    if body.grade is not None and body.grade not in GRADES:
        raise HTTPException(422, "grade must be one of A, B, C, D, E, F or null")
    source.admiralty_grade = body.grade
    session.commit()
    return _grade_row(source)
