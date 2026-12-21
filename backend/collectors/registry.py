"""Source types and their rules."""

from __future__ import annotations

from dataclasses import dataclass

from backend.collectors.advisory_collector import CisaKevCollector, CsafAdvisoryCollector
from backend.collectors.api_collector import (
    MispCollector,
    OtxCollector,
    RansomwareLiveCollector,
    TelegramCollector,
    UrlhausCollector,
)
from backend.collectors.base import BaseCollector
from backend.collectors.onion_collector import OnionCollector
from backend.collectors.rss_collector import RssCollector, WebPageCollector


@dataclass(frozen=True)
class SourceType:
    collector: type[BaseCollector]
    authentication_method: str = "none"
    min_polling_interval: int = 300
    min_request_interval: float = 1.0  # seconds between requests to the source
    queue: str = "collect"
    credential_hosts_setting: str | None = None
    requires_terms_review: bool = False
    requires_authorization: bool = False


SOURCE_TYPES: dict[str, SourceType] = {
    "misp": SourceType(MispCollector, "api_key_header", credential_hosts_setting="misp_hosts"),
    "otx": SourceType(
        OtxCollector,
        "api_key_header",
        min_request_interval=2.0,
        credential_hosts_setting="otx_hosts",
    ),
    "urlhaus": SourceType(
        UrlhausCollector,
        "auth_key_header",
        min_polling_interval=300,
        credential_hosts_setting="urlhaus_hosts",
    ),
    "cisa_kev": SourceType(CisaKevCollector),
    "cisa_csaf": SourceType(CsafAdvisoryCollector),
    "rss": SourceType(RssCollector),
    "telegram_bot": SourceType(
        TelegramCollector,
        "bot_token",
        min_polling_interval=60,
        credential_hosts_setting="telegram_hosts",
        requires_authorization=True,
    ),
    "ransomware_live": SourceType(
        RansomwareLiveCollector,
        min_polling_interval=900,
        min_request_interval=61.0,
        requires_terms_review=True,
    ),
    "web_page": SourceType(
        WebPageCollector,
        min_polling_interval=3600,
        min_request_interval=5.0,
        requires_terms_review=True,
    ),
    "onion": SourceType(
        OnionCollector,
        min_polling_interval=3600,
        min_request_interval=10.0,
        queue="onion",
        requires_terms_review=True,
        requires_authorization=True,
    ),
}
