"""Build a MISP event from indicators and (only when asked) push it to my own MISP.

Push is write access to another system, so it is never automatic: the API call defaults to a
dry run that only shows the event, and a real push needs ``confirm=true`` and its own key.
New events are created with distribution 0, which means "my organisation only" in MISP.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from backend.config import Settings
from backend.database.models import Observable
from backend.errors import ConfigurationError
from backend.integrations.export import query_observables
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import clean_text
from backend.security.url_guard import Resolver, UrlPolicy, system_resolver

# (MISP attribute type, MISP category) for each indicator type
MISP_TYPES: dict[str, tuple[str, str]] = {
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "md5": ("md5", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "sha256": ("sha256", "Payload delivery"),
    "email": ("email-src", "Payload delivery"),
    "cve": ("vulnerability", "External analysis"),
    "btc": ("btc", "Financial fraud"),
}
TO_IDS_MIN_CONFIDENCE = 70
MAX_ATTRIBUTES = 2000


def attribute_for(obs: Observable) -> dict[str, Any] | None:
    mapped = MISP_TYPES.get(obs.obs_type)
    if mapped is None:
        return None
    kind, category = mapped
    note = f"Beacon-Tower confidence {obs.confidence if obs.confidence is not None else 'n/a'}"
    if obs.is_demo:
        note = "DEMO DATA. " + note
    return {
        "type": kind,
        "category": category,
        "value": obs.value,
        "to_ids": bool(obs.confidence is not None and obs.confidence >= TO_IDS_MIN_CONFIDENCE)
        and obs.obs_type != "cve",
        "comment": clean_text(note, 200, single_line=True),
        "distribution": 0,
    }


def build_event(
    session: Session,
    *,
    min_confidence: int = 50,
    include_demo: bool = False,
    limit: int = 500,
    when: datetime | None = None,
) -> dict[str, Any]:
    rows = query_observables(
        session,
        min_confidence=min_confidence,
        include_demo=include_demo,
        limit=min(limit, MAX_ATTRIBUTES),
    )
    attributes = [a for a in (attribute_for(o) for o in rows) if a]
    stamp = (when or datetime.now()).strftime("%Y-%m-%d")
    demo = include_demo and any(o.is_demo for o in rows)
    tags = [{"name": "tlp:amber"}, {"name": "beacon-tower:export"}]
    if demo:
        tags.append({"name": "beacon-tower:demo-data"})
    return {
        "Event": {
            "info": ("DEMO DATA: " if demo else "") + f"Beacon-Tower indicators {stamp}",
            "distribution": 0,
            "threat_level_id": 4,
            "analysis": 0,
            "Tag": tags,
            "Attribute": attributes,
        }
    }


def _policy(url: str) -> UrlPolicy:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        raise ConfigurationError("NW_MISP_PUSH_URL must be an http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return UrlPolicy(
        allowed_hosts=frozenset({host}),
        allowed_ports=frozenset({port}),
        private_hosts=frozenset({host}),  # my own MISP, often on a private address
        http_hosts=frozenset({host}) if parts.scheme == "http" else frozenset(),
        allow_loopback=host in ("localhost", "127.0.0.1"),
    )


def push_event(
    settings: Settings,
    event: dict[str, Any],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> str:
    """Create the event in MISP. Returns the new event id if MISP says one."""
    key = settings.cred_misp_push_api_key.get_secret_value()
    if not settings.misp_push_url or not key:
        raise ConfigurationError("set NW_MISP_PUSH_URL and NW_CRED_MISP_PUSH_API_KEY first")
    base = settings.misp_push_url.rstrip("/")

    async def go() -> str:
        client = SafeHttpClient(settings, _policy(base), transport=transport, resolver=resolver)
        response = await client.request(
            "POST",
            f"{base}/events/add",
            headers={"Accept": "application/json"},
            secret_headers={"Authorization": key},
            json=event,
        )
        import json

        body = json.loads(response.content or b"{}")
        return str((body.get("Event") or {}).get("id", ""))

    return asyncio.run(go())
