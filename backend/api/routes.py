"""REST API under /api/v1."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from backend.api import schemas
from backend.api.auth import get_role, require_admin
from backend.collectors.registry import SOURCE_TYPES
from backend.database.models import (
    AnalystReview,
    CollectionErrorLog,
    CollectionRun,
    IntelligenceRecord,
    RawDocument,
    ReliabilitySnapshot,
    Source,
)
from backend.processors.reliability import update_reliability
from backend.security.sanitizer import clean_text
from backend.services import source_service
from backend.services.monitoring import dashboard_summary

router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_role)])
admin = [Depends(require_admin)]


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session


def _source(session: Session, source_id: int) -> Source:
    source = session.get(Source, source_id)
    if source is None:
        raise HTTPException(404, "source not found")
    return source


def _record(session: Session, event_id: str) -> IntelligenceRecord:
    record = session.get(IntelligenceRecord, event_id)
    if record is None:
        raise HTTPException(404, "record not found")
    return record


@router.get("/source-types")
def source_types() -> list[dict]:
    return [
        {
            "source_type": name,
            "authentication_method": kind.authentication_method,
            "min_polling_interval": kind.min_polling_interval,
            "requires_terms_review": kind.requires_terms_review,
            "requires_authorization": kind.requires_authorization,
        }
        for name, kind in SOURCE_TYPES.items()
    ]


@router.get("/sources", response_model=list[schemas.SourceOut])
def list_sources(session: Session = Depends(get_session)):
    return list(session.scalars(select(Source).order_by(Source.id)))


@router.post("/sources", response_model=schemas.SourceOut, status_code=201, dependencies=admin)
def create_source(
    body: schemas.SourceCreate, request: Request, session: Session = Depends(get_session)
):
    try:
        source = source_service.create_source(
            session, body.model_dump(), request.app.state.settings
        )
    except source_service.SourceConfigError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return source


@router.get("/sources/{source_id}", response_model=schemas.SourceOut)
def get_source(source_id: int, session: Session = Depends(get_session)):
    return _source(session, source_id)


@router.patch("/sources/{source_id}", response_model=schemas.SourceOut, dependencies=admin)
def patch_source(
    source_id: int,
    body: schemas.SourceUpdate,
    request: Request,
    session: Session = Depends(get_session),
):
    source = _source(session, source_id)
    changes = {
        k: v
        for k, v in body.model_dump(exclude_unset=True).items()
        if v is not None or k == "daily_quota"
    }
    try:
        # Disabling must always work, even if the stored config is no longer valid.
        if changes == {"enabled": False}:
            source.enabled = False
        else:
            source_service.update_source(session, source, changes, request.app.state.settings)
    except source_service.SourceConfigError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.commit()
    return source


@router.post("/sources/{source_id}/collect", status_code=202, dependencies=admin)
def trigger_collection(source_id: int, request: Request, session: Session = Depends(get_session)):
    source = _source(session, source_id)
    if not source.enabled:
        raise HTTPException(409, "source is disabled")
    try:
        task_id = request.app.state.enqueue(source.id, source.source_type, "api")
    except Exception as exc:  # broker unavailable
        raise HTTPException(503, f"could not queue the job ({type(exc).__name__})") from exc
    return {"task_id": task_id, "source_id": source.id, "status": "queued"}


@router.get("/sources/{source_id}/reliability", response_model=list[schemas.ReliabilityOut])
def reliability_history(
    source_id: int, limit: int = Query(20, ge=1, le=200), session: Session = Depends(get_session)
):
    _source(session, source_id)
    return list(
        session.scalars(
            select(ReliabilitySnapshot)
            .where(ReliabilitySnapshot.source_id == source_id)
            .order_by(ReliabilitySnapshot.id.desc())
            .limit(limit)
        )
    )


@router.get("/records", response_model=schemas.RecordPage)
def list_records(
    source_id: int | None = None,
    q: str | None = Query(None, max_length=200),
    tag: str | None = Query(None, max_length=100),
    include_duplicates: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
):
    filters = []
    if source_id is not None:
        filters.append(IntelligenceRecord.source_id == source_id)
    # When filtering by one source, show everything that source reported.
    elif not include_duplicates:
        filters.append(IntelligenceRecord.duplicate_of.is_(None))
    if q:
        filters.append(
            or_(
                IntelligenceRecord.title.icontains(q, autoescape=True),
                IntelligenceRecord.content.icontains(q, autoescape=True),
            )
        )
    if tag:
        needle = '"' + tag.lower().replace('"', "") + '"'
        filters.append(cast(IntelligenceRecord.tags, String).contains(needle, autoescape=True))
    total = session.scalar(select(func.count()).select_from(IntelligenceRecord).where(*filters))
    items = session.scalars(
        select(IntelligenceRecord)
        .where(*filters)
        .order_by(
            IntelligenceRecord.collected_at.desc(),
            IntelligenceRecord.published_at.desc().nulls_last(),
            IntelligenceRecord.event_id,
        )
        .limit(limit)
        .offset(offset)
    )
    return {"total": total, "limit": limit, "offset": offset, "items": list(items)}


def _with_attribution(session: Session, record: IntelligenceRecord) -> dict:
    root = record.duplicate_of or record.event_id
    related = session.scalars(
        select(IntelligenceRecord)
        .where(or_(IntelligenceRecord.event_id == root, IntelligenceRecord.duplicate_of == root))
        .order_by(IntelligenceRecord.collected_at, IntelligenceRecord.event_id)
    )
    data = schemas.RecordDetail.model_validate(record).model_dump()
    data["attributions"] = [schemas.Attribution.model_validate(r) for r in related]
    return data


@router.get("/records/{event_id}", response_model=schemas.RecordWithAttribution)
def get_record(event_id: str, session: Session = Depends(get_session)):
    return _with_attribution(session, _record(session, event_id))


@router.get("/records/{event_id}/raw", dependencies=admin)
def get_raw(event_id: str, session: Session = Depends(get_session)):
    """Raw bytes are untrusted: always served as an opaque download, never rendered."""
    record = _record(session, event_id)
    raw = session.get(RawDocument, record.raw_document_id)
    return Response(
        content=raw.raw_body,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{record.event_id}.raw"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Raw-SHA256": raw.raw_hash,
        },
    )


@router.post(
    "/records/{event_id}/reviews",
    response_model=schemas.RecordWithAttribution,
    status_code=201,
    dependencies=admin,
)
def review_record(
    event_id: str, body: schemas.ReviewCreate, session: Session = Depends(get_session)
):
    record = _record(session, event_id)
    session.add(
        AnalystReview(
            event_id=record.event_id,
            source_id=record.source_id,
            verdict=body.verdict,
            analyst=clean_text(body.analyst, 120, single_line=True),
            note=clean_text(body.note, 4000),
            reviewed_revision=record.revision,
        )
    )
    record.claim_status = "unverified" if body.verdict == "inconclusive" else body.verdict
    session.flush()
    update_reliability(session, session.get(Source, record.source_id))
    session.commit()
    return _with_attribution(session, record)


@router.get("/runs", response_model=list[schemas.RunOut])
def list_runs(
    source_id: int | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
):
    query = select(CollectionRun).order_by(CollectionRun.id.desc()).limit(limit)
    if source_id is not None:
        query = query.where(CollectionRun.source_id == source_id)
    if status:
        query = query.where(CollectionRun.status == status)
    return list(session.scalars(query))


@router.get("/errors", response_model=list[schemas.ErrorOut])
def list_errors(
    source_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
):
    query = select(CollectionErrorLog).order_by(CollectionErrorLog.id.desc()).limit(limit)
    if source_id is not None:
        query = query.where(CollectionErrorLog.source_id == source_id)
    return list(session.scalars(query))


@router.get("/dashboard/summary")
def summary(session: Session = Depends(get_session)) -> dict:
    return dashboard_summary(session)
