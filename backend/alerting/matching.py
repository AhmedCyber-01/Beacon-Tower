"""Decide which indicators a watchlist is interested in.

Four kinds of entry. Nothing here ever fetches or opens an indicator: matching is string and
network arithmetic only.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.database.models import Entity, EntityLink, Observable, Watchlist
from backend.processors.ioc_extractor import IocType

MATCH_TYPES = ("value", "domain", "cidr", "entity")
MAX_CANDIDATES = 50_000


def normalise_entry(match_type: str, value: str) -> str:
    """Validate and normalise an entry. Raises ``ValueError`` with a plain message."""
    text = value.strip()
    if match_type not in MATCH_TYPES:
        raise ValueError(f"match_type must be one of {', '.join(MATCH_TYPES)}")
    if not text or len(text) > 300 or any(ord(c) < 32 for c in text):
        raise ValueError("value is empty, too long or contains control characters")
    if match_type == "cidr":
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValueError("not a valid IP address or CIDR range") from exc
    if match_type == "domain":
        domain = text.lower().strip(".")
        if "/" in domain or "@" in domain or " " in domain or "." not in domain:
            raise ValueError("domain must look like example.com")
        return domain
    if match_type == "value":
        return text.lower() if text.upper().startswith("CVE-") or _hex_like(text) else text
    return text


def _hex_like(text: str) -> bool:
    return len(text) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in text)


def host_of(observable: Observable) -> str | None:
    """The host part of a domain, URL or email indicator."""
    if observable.obs_type == IocType.DOMAIN.value:
        return observable.value.lower()
    if observable.obs_type == IocType.URL.value:
        try:
            return (urlsplit(observable.value).hostname or "").lower() or None
        except ValueError:
            return None
    if observable.obs_type == IocType.EMAIL.value:
        return observable.value.rpartition("@")[2].lower() or None
    return None


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


@dataclass(frozen=True)
class Match:
    observable: Observable
    reason: str


def find_matches(session: Session, watchlist: Watchlist) -> list[Match]:
    """All indicators that match any entry. The first reason found is kept for each one."""
    found: dict[int, Match] = {}

    def keep(observable: Observable, reason: str) -> None:
        found.setdefault(observable.id, Match(observable, reason))

    values = [e.value for e in watchlist.entries if e.match_type == "value"]
    if values:
        lowered = {v.lower() for v in values}
        for obs in session.scalars(
            select(Observable).where(
                or_(Observable.value.in_(values), Observable.value.in_(lowered))
            )
        ):
            keep(obs, f"value {obs.value}")

    for domain in [e.value for e in watchlist.entries if e.match_type == "domain"]:
        candidates = session.scalars(
            select(Observable)
            .where(
                Observable.obs_type.in_(["domain", "url", "email"]),
                Observable.value.icontains(domain, autoescape=True),
            )
            .limit(MAX_CANDIDATES)
        )
        for obs in candidates:
            host = host_of(obs)
            if host and _under(host, domain):
                keep(obs, f"domain {domain}")

    networks = []
    for entry in watchlist.entries:
        if entry.match_type == "cidr":
            networks.append(ipaddress.ip_network(entry.value, strict=False))
    if networks:
        for obs in session.scalars(
            select(Observable)
            .where(Observable.obs_type.in_(["ipv4", "ipv6"]))
            .limit(MAX_CANDIDATES)
        ):
            try:
                address = ipaddress.ip_address(obs.value)
            except ValueError:
                continue
            for network in networks:
                if address.version == network.version and address in network:
                    keep(obs, f"range {network}")
                    break

    names = [e.value for e in watchlist.entries if e.match_type == "entity"]
    if names:
        rows = session.execute(
            select(Observable, Entity.name)
            .join(EntityLink, EntityLink.observable_id == Observable.id)
            .join(Entity, Entity.id == EntityLink.entity_id)
            .where(Entity.name.in_(names), EntityLink.valid_to.is_(None))
        )
        for obs, name in rows:
            keep(obs, f"linked to {name}")
    return list(found.values())
