"""API key authentication with two roles. Unset keys deny access."""

from __future__ import annotations

import secrets

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def get_role(request: Request, key: str | None = Security(_header)) -> str:
    settings = request.app.state.settings
    if key:
        for role, expected in (
            ("admin", settings.admin_api_key.get_secret_value()),
            ("reader", settings.read_api_key.get_secret_value()),
        ):
            if expected and secrets.compare_digest(key.encode(), expected.encode()):
                return role
    raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")


def require_admin(role: str = Depends(get_role)) -> str:
    if role != "admin":
        raise HTTPException(status_code=403, detail="admin key required")
    return role
