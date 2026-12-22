"""A read-only TAXII 2.1 server, so other tools can pull my indicators as STIX.

Two collections: real indicators, and DEMO DATA kept on its own so the two never mix.
Authentication is the same API key, sent as ``X-API-Key`` or as the HTTP Basic password.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from backend.api.auth import get_taxii_role
from backend.api.routes import get_session
from backend.stix.exporter import NAMESPACE, STIX_MEDIA_TYPE, build_bundle

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
ROOT = "beacon-tower"
ROOT_PATH = f"/taxii2/roots/{ROOT}/"
REAL_ID = str(uuid.uuid5(NAMESPACE, "taxii-collection:indicators"))
DEMO_ID = str(uuid.uuid5(NAMESPACE, "taxii-collection:demo-data"))
MAX_PAGE = 1000

router = APIRouter(prefix="/taxii2", dependencies=[Depends(get_taxii_role)])


def _reply(body: dict[str, Any]) -> JSONResponse:
    return JSONResponse(body, media_type=TAXII_MEDIA_TYPE)


def _collection(collection_id: str) -> dict[str, Any]:
    if collection_id == REAL_ID:
        title, description = "Beacon-Tower indicators", "Indicators collected from public sources."
    elif collection_id == DEMO_ID:
        title = "DEMO DATA"
        description = "DEMO DATA: synthetic sample indicators. Not real intelligence."
    else:
        raise HTTPException(404, "collection not found")
    return {
        "id": collection_id,
        "title": title,
        "description": description,
        "can_read": True,
        "can_write": False,
        "media_types": [STIX_MEDIA_TYPE],
    }


def _objects(
    session: Session, collection_id: str, since: datetime | None, types: set[str]
) -> list[dict[str, Any]]:
    _collection(collection_id)
    bundle = build_bundle(session, include_demo=collection_id == DEMO_ID, since=since, limit=5000)
    objects = bundle["objects"]
    if collection_id == DEMO_ID:
        objects = [o for o in objects if o.get("x_beacon_tower_demo") or o["type"] == "identity"]
    if types:
        objects = [o for o in objects if o["type"] in types]
    return objects


def _page(objects: list[dict[str, Any]], limit: int, next_: str | None) -> dict[str, Any]:
    try:
        start = int(next_) if next_ else 0
    except ValueError as exc:
        raise HTTPException(400, "invalid next token") from exc
    chunk = objects[start : start + limit]
    body: dict[str, Any] = {"objects": chunk}
    if start + limit < len(objects):
        body["more"] = True
        body["next"] = str(start + limit)
    return body


@router.get("/")
def discovery() -> JSONResponse:
    return _reply(
        {
            "title": "Beacon-Tower TAXII server",
            "description": "Read-only. Demo data is in its own collection.",
            "default": ROOT_PATH,
            "api_roots": [ROOT_PATH],
        }
    )


@router.get(f"/roots/{ROOT}/")
def api_root() -> JSONResponse:
    return _reply(
        {
            "title": "Beacon-Tower",
            "versions": [TAXII_MEDIA_TYPE],
            "max_content_length": 10 * 1024 * 1024,
        }
    )


@router.get(f"/roots/{ROOT}/collections/")
def collections() -> JSONResponse:
    return _reply({"collections": [_collection(REAL_ID), _collection(DEMO_ID)]})


@router.get(f"/roots/{ROOT}/collections/{{collection_id}}/")
def collection(collection_id: str) -> JSONResponse:
    return _reply(_collection(collection_id))


@router.get(f"/roots/{ROOT}/collections/{{collection_id}}/objects/")
def objects(
    collection_id: str,
    limit: int = Query(100, ge=1, le=MAX_PAGE),
    next: str | None = None,
    added_after: datetime | None = None,
    match_type: list[str] = Query(default=[], alias="match[type]"),
    session: Session = Depends(get_session),
) -> JSONResponse:
    found = _objects(session, collection_id, added_after, set(match_type))
    return JSONResponse(_page(found, limit, next), media_type=TAXII_MEDIA_TYPE)


@router.get(f"/roots/{ROOT}/collections/{{collection_id}}/objects/{{object_id}}/")
def one_object(
    collection_id: str, object_id: str, session: Session = Depends(get_session)
) -> JSONResponse:
    found = [o for o in _objects(session, collection_id, None, set()) if o["id"] == object_id]
    if not found:
        raise HTTPException(404, "object not found")
    return _reply({"objects": found})


@router.get(f"/roots/{ROOT}/collections/{{collection_id}}/manifest/")
def manifest(
    collection_id: str,
    limit: int = Query(100, ge=1, le=MAX_PAGE),
    next: str | None = None,
    session: Session = Depends(get_session),
) -> JSONResponse:
    found = _objects(session, collection_id, None, set())
    page = _page(found, limit, next)
    entries = [
        {
            "id": o["id"],
            "date_added": o.get("created"),
            "version": o.get("modified"),
            "media_type": STIX_MEDIA_TYPE,
        }
        for o in page.pop("objects")
    ]
    return JSONResponse({**page, "objects": entries}, media_type=TAXII_MEDIA_TYPE)
