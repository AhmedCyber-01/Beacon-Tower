"""Turn watchlist matches into alerts, and alerts into messages, without ever repeating.

* One alert per (watchlist, indicator). Seeing the indicator again only updates it.
* A second notification needs both time (``alert_renotify_hours``) and a real change (the
  score rose by ``alert_renotify_min_gain``), so a noisy feed cannot keep pinging me.
* Each channel is capped per hour. Over the cap, a delivery waits instead of being dropped.
* A failing channel is retried with growing delays, then given up on and left visible.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.alerting.channels import AlertMessage, Channel, build_channels
from backend.alerting.matching import find_matches
from backend.config import Settings
from backend.database.models import Alert, AlertDelivery, Observable, Watchlist
from backend.errors import CollectionFault, RateLimitedError
from backend.security.http_client import SafeHttpClient
from backend.security.sanitizer import clean_text, defang, redact
from backend.security.url_guard import Resolver, system_resolver

log = logging.getLogger("beacon-tower.alerts")
DEFANGED_TYPES = {"url", "domain", "ipv4", "ipv6", "email"}
RETRY_BASE = timedelta(minutes=5)
THROTTLE_WAIT = timedelta(minutes=10)
BATCH = 200


@dataclass
class AlertStats:
    new_alerts: int = 0
    renotified: int = 0
    sent: int = 0
    failed: int = 0
    throttled: int = 0
    gave_up: int = 0


def _queue(session: Session, alert: Alert, watchlist: Watchlist, now: datetime) -> None:
    for name in watchlist.channels:
        session.add(
            AlertDelivery(alert_id=alert.id, channel=name, status="pending", next_attempt_at=now)
        )


def evaluate(session: Session, settings: Settings, now: datetime) -> AlertStats:
    stats = AlertStats()
    for watchlist in session.scalars(select(Watchlist).where(Watchlist.enabled.is_(True))):
        if not watchlist.entries:
            continue
        for match in find_matches(session, watchlist):
            obs = match.observable
            score = obs.confidence or 0
            if score < watchlist.min_confidence:
                continue
            alert = session.scalar(
                select(Alert).where(
                    Alert.watchlist_id == watchlist.id, Alert.observable_id == obs.id
                )
            )
            if alert is None:
                alert = Alert(
                    watchlist_id=watchlist.id,
                    observable_id=obs.id,
                    matched_on=clean_text(match.reason, 400, single_line=True),
                    confidence=obs.confidence,
                    first_matched_at=now,
                    last_matched_at=now,
                    is_demo=obs.is_demo,
                )
                session.add(alert)
                session.flush()
                _queue(session, alert, watchlist, now)
                stats.new_alerts += 1
                continue
            if obs.last_seen > alert.last_matched_at:
                alert.match_count += 1
            alert.last_matched_at = now
            quiet_for = now - (alert.last_notified_at or alert.first_matched_at)
            gained = score - (alert.confidence or 0)
            if (
                alert.last_notified_at is not None
                and quiet_for >= timedelta(hours=settings.alert_renotify_hours)
                and gained >= settings.alert_renotify_min_gain
            ):
                _queue(session, alert, watchlist, now)
                stats.renotified += 1
    session.flush()
    return stats


def message_for(alert: Alert, obs: Observable) -> AlertMessage:
    shown = defang(obs.value) if obs.obs_type in DEFANGED_TYPES else clean_text(obs.value, 300)
    return AlertMessage(
        alert_id=alert.id,
        watchlist=alert.watchlist.name,
        obs_type=obs.obs_type,
        value=shown,
        raw_value=obs.value,
        confidence=obs.confidence,
        reason=alert.matched_on,
        sources=obs.source_count,
        first_seen=obs.first_seen.isoformat(timespec="seconds"),
        last_seen=obs.last_seen.isoformat(timespec="seconds"),
        is_demo=alert.is_demo,
    )


async def _send(
    channel: Channel,
    message: AlertMessage,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None,
    resolver: Resolver,
) -> None:
    policy = channel.policy()
    client = (
        SafeHttpClient(settings, policy, transport=transport, resolver=resolver)
        if policy is not None
        else None
    )
    await channel.send(client, message)


def _sent_last_hour(session: Session, now: datetime) -> dict[str, int]:
    rows = session.execute(
        select(AlertDelivery.channel, func.count())
        .where(AlertDelivery.status == "sent", AlertDelivery.sent_at >= now - timedelta(hours=1))
        .group_by(AlertDelivery.channel)
    )
    return {channel: count for channel, count in rows}


def deliver(
    session: Session,
    settings: Settings,
    now: datetime,
    *,
    channels: dict[str, Channel] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> AlertStats:
    stats = AlertStats()
    available = channels if channels is not None else build_channels(settings)[0]
    sent = _sent_last_hour(session, now)
    due = list(
        session.scalars(
            select(AlertDelivery)
            .where(
                AlertDelivery.status.in_(["pending", "failed", "throttled"]),
                AlertDelivery.next_attempt_at <= now,
            )
            .order_by(AlertDelivery.id)
            .limit(BATCH)
        )
    )
    secrets = settings.secret_values()
    for delivery in due:
        channel = available.get(delivery.channel)
        if channel is None:
            delivery.status, delivery.error = "gave_up", "channel is not configured"
            stats.gave_up += 1
            continue
        if sent.get(delivery.channel, 0) >= settings.alert_max_per_hour:
            delivery.status = "throttled"
            delivery.next_attempt_at = now + THROTTLE_WAIT
            stats.throttled += 1
            continue
        alert = delivery.alert
        message = message_for(alert, alert.observable)
        try:
            asyncio.run(_send(channel, message, settings, transport, resolver))
        except RateLimitedError as exc:
            wait = min(max(exc.retry_after or 60.0, 30.0), 3600.0)
            delivery.status, delivery.next_attempt_at = "throttled", now + timedelta(seconds=wait)
            stats.throttled += 1
            continue
        except Exception as exc:
            delivery.attempts += 1
            fault = exc.error_type if isinstance(exc, CollectionFault) else type(exc).__name__
            delivery.error = clean_text(redact(f"{fault}: {exc}", secrets), 300, single_line=True)
            if delivery.attempts >= settings.alert_max_attempts:
                delivery.status = "gave_up"
                stats.gave_up += 1
            else:
                delivery.status = "failed"
                delivery.next_attempt_at = now + RETRY_BASE * (2 ** (delivery.attempts - 1))
                stats.failed += 1
            log.warning(
                "alert delivery failed",
                extra={
                    "channel": delivery.channel,
                    "alert_id": alert.id,
                    "attempt": delivery.attempts,
                },
            )
            continue
        delivery.status, delivery.error, delivery.sent_at = "sent", None, now
        delivery.attempts += 1
        alert.last_notified_at = now
        alert.confidence = alert.observable.confidence
        sent[delivery.channel] = sent.get(delivery.channel, 0) + 1
        stats.sent += 1
    session.flush()
    return stats


def send_test(
    settings: Settings,
    name: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> str:
    """Send one clearly labelled test message. Returns ``ok`` or a short reason."""
    channels, problems = build_channels(settings)
    channel = channels.get(name)
    if channel is None:
        return problems.get(name) or f"{name} is not configured"
    now = datetime.now().astimezone()
    message = AlertMessage(
        alert_id=0, watchlist="test", obs_type="ipv4", value="203.0.113[.]10",
        raw_value="203.0.113.10", confidence=50, reason="test message", sources=1,
        first_seen=now.isoformat(timespec="seconds"), last_seen=now.isoformat(timespec="seconds"),
        is_demo=True,
    )  # fmt: skip
    try:
        asyncio.run(_send(channel, message, settings, transport, resolver))
    except Exception as exc:
        fault = exc.error_type if isinstance(exc, CollectionFault) else type(exc).__name__
        return clean_text(
            redact(f"{fault}: {exc}", settings.secret_values()), 200, single_line=True
        )
    return "ok"
