"""Run enrichment for observables that need it, politely and one provider at a time."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.config import Settings
from backend.database.models import Enrichment, Observable
from backend.enrichment.providers import PROVIDERS, Context, Provider, RdapAgeProvider
from backend.errors import CollectionFault, PermanentHTTPError, RateLimitedError
from backend.scheduler.locks import Coordinator
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import redact
from backend.security.url_guard import Resolver, UrlPolicy, system_resolver
from backend.utils import utcnow

log = logging.getLogger("beacon-tower.enrichment")
MAX_COOLDOWN_SECONDS = 3600
MAX_BACKOFF_EXPONENT = 6


@dataclass
class EnrichmentStats:
    looked_up: int = 0
    found: int = 0
    not_found: int = 0
    errors: int = 0
    skipped_providers: dict[str, str] = field(default_factory=dict)
    paused_providers: list[str] = field(default_factory=list)


def _policy(provider: Provider, settings: Settings) -> UrlPolicy:
    hosts = (
        provider.hosts_for(settings) if isinstance(provider, RdapAgeProvider) else provider.hosts
    )
    return UrlPolicy(
        allowed_hosts=frozenset(hosts),
        allowed_ports=settings.allowed_port_set,
        allow_loopback=settings.allow_loopback,
    )


def _pending(session: Session, provider: Provider, limit: int) -> list[Observable]:
    """Observables this provider supports and has no fresh answer for, busiest first."""
    now = utcnow()
    fresh = select(Enrichment.observable_id).where(
        Enrichment.provider == provider.name, Enrichment.expires_at > now
    )
    return list(
        session.scalars(
            select(Observable)
            .where(Observable.obs_type.in_(provider.types), Observable.id.not_in(fresh))
            .order_by(Observable.source_count.desc(), Observable.last_seen.desc())
            .limit(limit)
        )
    )


def _store(
    session: Session,
    provider: Provider,
    observable: Observable,
    status: str,
    data: dict,
    error: str | None = None,
    ttl: timedelta | None = None,
) -> None:
    now = utcnow()
    row = session.scalar(
        select(Enrichment).where(
            Enrichment.observable_id == observable.id, Enrichment.provider == provider.name
        )
    )
    if row is None:
        row = Enrichment(observable_id=observable.id, provider=provider.name)
        session.add(row)
    row.status, row.data, row.error = status, data, error
    row.fetched_at, row.expires_at = now, now + (ttl or provider.ttl)


def _error_backoff(previous: Enrichment | None) -> tuple[int, timedelta]:
    """Failed lookups wait 15 min, 30 min, 1 h, ... up to about 16 h before the next try."""
    attempts = int((previous.data or {}).get("attempts", 0)) + 1 if previous else 1
    return attempts, timedelta(minutes=15 * 2 ** min(attempts - 1, MAX_BACKOFF_EXPONENT))


async def _run_provider(
    session: Session,
    provider: Provider,
    settings: Settings,
    coordinator: Coordinator,
    observables: list[Observable],
    transport: httpx.AsyncBaseTransport | None,
    resolver: Resolver,
    stats: EnrichmentStats,
) -> None:
    client = None
    if provider.needs_network:
        client = SafeHttpClient(
            settings,
            _policy(provider, settings),
            transport=transport,
            resolver=resolver,
            coordinator=coordinator,
            rate_key=f"enrich:{provider.name}",
            min_interval=provider.min_interval(settings),
        )
    ctx = Context(settings, session, client)
    secrets = settings.secret_values()
    for observable in observables:
        previous = session.scalar(
            select(Enrichment).where(
                Enrichment.observable_id == observable.id, Enrichment.provider == provider.name
            )
        )
        stats.looked_up += 1
        try:
            result = await provider.lookup(
                ctx, observable.obs_type, observable.value, observable.id
            )
        except RateLimitedError as exc:
            pause = min(MAX_COOLDOWN_SECONDS, max(60.0, exc.retry_after or 60.0))
            coordinator.set_cooldown(f"enrich:{provider.name}", pause)
            stats.paused_providers.append(provider.name)
            stats.looked_up -= 1
            log.warning("enrichment provider %s is rate limited for %.0fs", provider.name, pause)
            return
        except PermanentHTTPError as exc:
            if exc.status != 404:
                raise
            _store(session, provider, observable, "not_found", {})
            stats.not_found += 1
            continue
        except CollectionFault as exc:
            attempts, wait = _error_backoff(previous)
            message = redact(f"{exc.error_type}: {exc}", secrets)[:500]
            _store(session, provider, observable, "error", {"attempts": attempts}, message, wait)
            stats.errors += 1
            if exc.error_type in ("authentication_failed", "access_restricted"):
                coordinator.set_cooldown(f"enrich:{provider.name}", MAX_COOLDOWN_SECONDS)
                stats.paused_providers.append(provider.name)
                return  # a rejected key will not start working for the next indicator
            continue
        _store(session, provider, observable, result.status, result.data)
        stats.found += result.status == "ok"
        stats.not_found += result.status == "not_found"
        session.flush()


def enrich_pending(
    session_factory: sessionmaker[Session],
    settings: Settings,
    coordinator: Coordinator,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
    limit: int | None = None,
) -> EnrichmentStats:
    stats = EnrichmentStats()
    limit = limit or settings.enrich_batch_size
    for provider in PROVIDERS:
        reason = provider.availability(settings)
        if reason:
            stats.skipped_providers[provider.name] = reason
            continue
        if coordinator.cooldown_remaining(f"enrich:{provider.name}") > 0:
            stats.paused_providers.append(provider.name)
            continue
        with session_factory() as session:
            observables = _pending(session, provider, limit)
            if observables:
                asyncio.run(
                    _run_provider(
                        session,
                        provider,
                        settings,
                        coordinator,
                        observables,
                        transport,
                        resolver,
                        stats,
                    )
                )
            session.commit()
    return stats


__all__ = ["EnrichmentStats", "enrich_pending"]
