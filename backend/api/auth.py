"""API key authentication with two roles. Unset keys deny access."""

from __future__ import annotations

import base64
import binascii
import secrets

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from backend.config import Settings

_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def role_for_key(settings: Settings, key: str | None) -> str | None:
    if not key:
        return None
    for role, expected in (
        ("admin", settings.admin_api_key.get_secret_value()),
        ("reader", settings.read_api_key.get_secret_value()),
    ):
        if expected and secrets.compare_digest(key.encode(), expected.encode()):
            return role
    return None


def get_role(request: Request, key: str | None = Security(_header)) -> str:
    role = role_for_key(request.app.state.settings, key)
    if role is None:
        raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")
    return role


def get_taxii_role(request: Request, key: str | None = Security(_header)) -> str:
    """TAXII clients usually send HTTP Basic, so also accept the API key as the password."""
    settings = request.app.state.settings
    role = role_for_key(settings, key)
    if role is None:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() == "basic" and token:
            try:
                _, _, password = base64.b64decode(token, validate=True).decode().partition(":")
            except (binascii.Error, UnicodeDecodeError):
                password = ""
            role = role_for_key(settings, password)
    if role is None:
        raise HTTPException(
            status_code=401,
            detail="missing or invalid credentials",
            headers={"WWW-Authenticate": 'Basic realm="beacon-tower"'},
        )
    return role


def require_admin(role: str = Depends(get_role)) -> str:
    if role != "admin":
        raise HTTPException(status_code=403, detail="admin key required")
    return role
