"""FastAPI application factory.

uvicorn backend.main:create_app --factory
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.engine import Engine

from backend.api.ai_routes import router as ai_router
from backend.api.alert_routes import router as alert_router
from backend.api.dashboard_api import router as dashboard_router
from backend.api.integration_routes import router as integration_router
from backend.api.pipeline_routes import router as pipeline_router
from backend.api.routes import router
from backend.api.scoring_routes import router as scoring_router
from backend.api.taxii_routes import router as taxii_router
from backend.config import Settings, get_settings
from backend.database.db import init_db, make_engine, make_session_factory
from backend.observability import install as install_observability
from backend.services.source_service import seed_sources

DASHBOARD_DIR = Path(__file__).parent / "dashboard"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; media-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _default_enqueue(source_id: int, source_type: str, trigger: str) -> str:
    from backend.scheduler.jobs import enqueue_collection

    return enqueue_collection(source_id, source_type, trigger)


def create_app(
    settings: Settings | None = None, engine: Engine | None = None, enqueue=None, seed: bool = True
) -> FastAPI:
    settings = settings or get_settings()
    engine = engine or make_engine(settings.database_url)
    factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        init_db(engine)
        if seed:
            with factory() as session:
                seed_sources(session, settings)
                session.commit()
        if not settings.admin_api_key.get_secret_value():
            logging.getLogger("beacon-tower").warning(
                "NW_ADMIN_API_KEY is not set; protected endpoints will reject everything"
            )
        yield

    app = FastAPI(title="Beacon-Tower - Collection Engine", version="1.0.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.session_factory = factory
    app.state.enqueue = enqueue or _default_enqueue
    install_observability(app, factory)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.path.startswith(("/dashboard", "/static")):
            response.headers["Content-Security-Policy"] = CSP
        return response

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/ready")
    def ready():
        checks = {}
        try:
            with factory() as session:
                session.execute(text("SELECT 1"))
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
        try:
            import redis

            redis.Redis.from_url(
                settings.redis_url, socket_connect_timeout=2, socket_timeout=2
            ).ping()
            checks["redis"] = "ok"
        except Exception:
            checks["redis"] = "unavailable"
        healthy = all(v == "ok" for v in checks.values())
        return JSONResponse(checks, status_code=200 if healthy else 503)

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/dashboard")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(DASHBOARD_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")
    app.include_router(router)
    app.include_router(pipeline_router)
    app.include_router(scoring_router)
    app.include_router(ai_router)
    app.include_router(alert_router)
    app.include_router(integration_router)
    app.include_router(taxii_router)
    app.include_router(dashboard_router)
    return app
