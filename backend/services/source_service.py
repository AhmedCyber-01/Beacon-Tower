"""Create, update and seed source configuration records."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.collectors.registry import SOURCE_TYPES
from backend.config import Settings, csv_set
from backend.database.models import Source
from backend.errors import BlockedURLError
from backend.security.url_guard import UrlPolicy, validate_onion_url, validate_url

log = logging.getLogger("beacon-tower.sources")

_SECRET_WORDS = ("key", "token", "password", "secret", "cookie", "authorization_header")


class SourceConfigError(ValueError):
    pass


def validate_source(data: dict, settings: Settings) -> dict:
    """Validate a complete source definition and fill derived fields."""
    kind = SOURCE_TYPES.get(data.get("source_type", ""))
    if kind is None:
        raise SourceConfigError(f"source_type must be one of: {', '.join(SOURCE_TYPES)}")
    options = dict(data.get("options") or {})
    for name in options:
        if any(word in name.lower() for word in _SECRET_WORDS):
            raise SourceConfigError(
                f"option '{name}' looks like a secret; credentials belong in environment variables"
            )
    if data["polling_interval"] < kind.min_polling_interval:
        raise SourceConfigError(
            f"polling_interval for {data['source_type']} must be at least "
            f"{kind.min_polling_interval} seconds"
        )
    enabled = bool(data.get("enabled"))
    if enabled and kind.requires_terms_review and options.get("terms_reviewed") is not True:
        raise SourceConfigError("set options.terms_reviewed=true after reviewing the site's terms")
    if (
        enabled
        and kind.requires_authorization
        and not str(options.get("authorization_ref", "")).strip()
    ):
        raise SourceConfigError(
            "options.authorization_ref must record who authorised this collection"
        )
    urls = options.get("urls")
    if urls is not None and (
        not isinstance(urls, list) or not all(isinstance(u, str) for u in urls)
    ):
        raise SourceConfigError("options.urls must be a list of strings")
    all_urls = [data["base_url"], *(urls or [])]

    try:
        if data["source_type"] == "onion":
            allowlist = csv_set(settings.onion_allowlist)
            domains = sorted({validate_onion_url(u, allowlist) for u in all_urls})
        else:
            domains = sorted(
                {d.strip().lower() for d in data.get("allowed_domains") or [] if d.strip()}
                or {(urlsplit(u).hostname or "").lower() for u in all_urls}
            )
            outside = set(domains) - settings.allowed_domain_set
            if outside:
                raise SourceConfigError(
                    "domain(s) not in NW_ALLOWED_DOMAINS/NW_MISP_HOSTS: "
                    + ", ".join(sorted(outside))
                )
            policy = UrlPolicy(
                frozenset(domains),
                settings.allowed_port_set,
                csv_set(settings.private_hosts),
                csv_set(settings.http_hosts),
                settings.allow_loopback,
            )
            for url in all_urls:
                validate_url(url, policy)
    except BlockedURLError as exc:
        raise SourceConfigError(str(exc)) from exc

    parts = urlsplit(data["base_url"])
    if parts.query or parts.fragment:
        if kind.credential_hosts_setting:
            raise SourceConfigError("base_url must not contain a query string or fragment")
    if kind.credential_hosts_setting:
        approved = csv_set(getattr(settings, kind.credential_hosts_setting))
        if (parts.hostname or "").lower() not in approved:
            raise SourceConfigError(
                f"this source type sends a credential, so the host must be listed in "
                f"NW_{kind.credential_hosts_setting.upper()}"
            )
    if data["source_type"] == "telegram_bot" and not options.get("allowed_chats"):
        raise SourceConfigError("options.allowed_chats must list the authorised channels")

    return {
        **data,
        "options": options,
        "allowed_domains": domains,
        "authentication_method": kind.authentication_method,
    }


def _check_single_telegram(session: Session, source_type: str, exclude_id: int | None) -> None:
    if source_type != "telegram_bot":
        return
    query = select(Source.id).where(Source.source_type == "telegram_bot")
    if exclude_id is not None:
        query = query.where(Source.id != exclude_id)
    if session.scalar(query.limit(1)) is not None:
        raise SourceConfigError(
            "only one telegram_bot source is supported (sources would consume each other's updates)"
        )


def create_source(session: Session, data: dict, settings: Settings) -> Source:
    clean = validate_source(data, settings)
    if session.scalar(select(Source.id).where(Source.source_name == clean["source_name"])):
        raise SourceConfigError("a source with this name already exists")
    _check_single_telegram(session, clean["source_type"], None)
    source = Source(**clean, reliability_rating=clean.get("base_reliability", 0.5))
    session.add(source)
    session.flush()
    return source


def update_source(session: Session, source: Source, changes: dict, settings: Settings) -> Source:
    current = {
        name: getattr(source, name)
        for name in (
            "source_name",
            "source_type",
            "base_url",
            "enabled",
            "polling_interval",
            "base_reliability",
            "allowed_domains",
            "options",
            "daily_quota",
        )
    }
    if "base_url" in changes and "allowed_domains" not in changes:
        current["allowed_domains"] = []  # re-derive from the new URL
    clean = validate_source({**current, **changes}, settings)
    url_changed = clean["base_url"] != source.base_url
    for name, value in clean.items():
        setattr(source, name, value)
    if url_changed:
        source.cursor = {}
    # A configuration change is the operator's signal that a block was resolved.
    # A rate limit set by the source itself is never cleared this way.
    if source.health in ("blocked", "misconfigured", "failed") and set(changes) - {"enabled"}:
        source.next_allowed_at = None
        source.consecutive_failures = 0
    session.flush()
    return source


def seed_sources(session: Session, settings: Settings, path: str | None = None) -> int:
    """Insert default sources that do not exist yet. Never overwrites operator edits."""
    file = Path(path or settings.seed_sources_file)
    if not file.is_file():
        log.warning("seed file %s not found", file)
        return 0
    created = 0
    for entry in json.loads(file.read_text(encoding="utf-8")):
        if session.scalar(select(Source.id).where(Source.source_name == entry["source_name"])):
            continue
        try:
            create_source(session, entry, settings)
            created += 1
        except (SourceConfigError, KeyError) as exc:
            log.info("seed source %r skipped: %s", entry.get("source_name"), exc)
    return created
