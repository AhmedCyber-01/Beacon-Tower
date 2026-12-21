"""Collector interface shared by every integration.

A collector only *reads* from a source and returns ``RawItem`` objects. It never
touches the database, so a failure half way through cannot corrupt stored data.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from backend.config import Settings, csv_set
from backend.errors import CollectionFault, ConfigurationError, MalformedResponseError
from backend.processors.normalizer import RawItem, load_json
from backend.security.http_client import JSON_TYPES, SafeHttpClient
from backend.utils import utcnow


@dataclass(frozen=True)
class SourceConfig:
    """A detached snapshot of a source row."""

    id: int
    name: str
    source_type: str
    base_url: str
    options: dict = field(default_factory=dict)
    cursor: dict = field(default_factory=dict)


@dataclass
class ItemFault:
    ref: str
    error_type: str
    message: str


@dataclass
class FetchResult:
    items: list[RawItem] = field(default_factory=list)
    cursor: dict = field(default_factory=dict)  # saved only after items are stored
    item_faults: list[ItemFault] = field(default_factory=list)
    interrupted: CollectionFault | None = None  # stopped early; retry the rest
    not_modified: bool = False


class BaseCollector(ABC):
    def __init__(self, source: SourceConfig, client: SafeHttpClient, settings: Settings):
        self.source = source
        self.client = client
        self.settings = settings

    @abstractmethod
    async def collect(self) -> FetchResult:
        """Fetch new intelligence since ``source.cursor``."""

    # -- helpers --------------------------------------------------------------
    def now(self) -> datetime:
        return utcnow()

    def int_option(self, name: str, default: int, minimum: int = 1, maximum: int = 10_000) -> int:
        try:
            value = int(self.source.options.get(name, default))
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"option '{name}' must be an integer") from exc
        return max(minimum, min(maximum, value))

    def credential(self, setting_name: str, hosts_setting: str) -> str:
        """Return a secret only if this source points at a host approved to receive it."""
        secret = getattr(self.settings, setting_name).get_secret_value()
        if not secret:
            raise ConfigurationError(f"environment variable NW_{setting_name.upper()} is not set")
        host = (urlsplit(self.source.base_url).hostname or "").lower()
        if host not in csv_set(getattr(self.settings, hosts_setting)):
            raise ConfigurationError(
                f"refusing to send NW_{setting_name.upper()} to '{host}' "
                f"(not listed in NW_{hosts_setting.upper()})"
            )
        return secret

    async def get_json(self, url: str, **kwargs: Any) -> Any:
        response = await self.client.get(url, accept=JSON_TYPES, **kwargs)
        return load_json(response.content)

    @staticmethod
    def require_list(payload: Any, key: str) -> list:
        value = payload.get(key) if isinstance(payload, dict) else None
        if not isinstance(value, list):
            raise MalformedResponseError(f"response is missing the '{key}' list")
        return value

    def bad_item(self, result: FetchResult, ref: object, message: str) -> None:
        result.item_faults.append(ItemFault(str(ref)[:600], "malformed_item", message))
