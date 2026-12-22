"""Send indicators to Splunk through the HTTP Event Collector (HEC).

Alerts already reach Splunk through the ``splunk`` alert channel. This pushes the current
high-confidence indicators too, which is what a lookup or a detection search needs.
"""

from __future__ import annotations

import asyncio

import httpx
from sqlalchemy.orm import Session

from backend.alerting.channels import SplunkChannel
from backend.config import Settings
from backend.errors import ConfigurationError
from backend.integrations.export import query_observables
from backend.security.http_client import SafeHttpClient
from backend.security.url_guard import Resolver, system_resolver

MAX_EVENTS = 500


def push_indicators(
    session: Session,
    settings: Settings,
    *,
    min_confidence: int = 60,
    include_demo: bool = False,
    limit: int = 200,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = system_resolver,
) -> int:
    token = settings.cred_splunk_hec_token.get_secret_value()
    if not settings.splunk_hec_url or not token:
        raise ConfigurationError("set NW_SPLUNK_HEC_URL and NW_CRED_SPLUNK_HEC_TOKEN first")
    rows = query_observables(
        session,
        min_confidence=min_confidence,
        include_demo=include_demo,
        limit=min(limit, MAX_EVENTS),
    )
    channel = SplunkChannel(settings.splunk_hec_url, token, settings.splunk_index)

    async def go() -> int:
        client = SafeHttpClient(settings, channel.policy(), transport=transport, resolver=resolver)
        for obs in rows:
            body = {
                "sourcetype": "beacon-tower:indicator",
                "source": "beacon-tower",
                "event": {
                    "type": obs.obs_type,
                    "indicator": obs.value,
                    "confidence": obs.confidence,
                    "source_count": obs.source_count,
                    "first_seen": obs.first_seen.isoformat(timespec="seconds"),
                    "last_seen": obs.last_seen.isoformat(timespec="seconds"),
                    "demo_data": obs.is_demo,
                },
            }
            if settings.splunk_index:
                body["index"] = settings.splunk_index
            await client.request(
                "POST",
                settings.splunk_hec_url,
                secret_headers={"Authorization": f"Splunk {token}"},
                json=body,
            )
        return len(rows)

    return asyncio.run(go())
