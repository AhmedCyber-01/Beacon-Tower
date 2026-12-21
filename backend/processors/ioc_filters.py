"""Drop indicators that are almost certainly false positives.

Each rule returns a short reason, so we can count what was dropped and why. The lists
live in plain text files under ``data/filters`` and can be extended without code changes.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from backend.processors.ioc_extractor import ExtractedIoc, IocType, registrable_domain

FILTER_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "filters"
RESERVED_SUFFIXES = (
    ".example",
    ".invalid",
    ".test",
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".arpa",
)
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _read_lines(path: Path | None) -> list[str]:
    if path is None or not path.is_file():
        return []
    lines = (line.strip() for line in path.read_text(encoding="utf-8").splitlines())
    return [line.lower() for line in lines if line and not line.startswith("#")]


@dataclass(frozen=True)
class FilterLists:
    top_sites: frozenset[str] = frozenset()
    sinkhole_domains: frozenset[str] = frozenset()
    benign_hashes: frozenset[str] = frozenset()
    ip_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    sinkhole_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    extra: dict[str, str] = field(default_factory=dict)


def _split_ips(entries: list[str]) -> tuple[set[str], list]:
    domains, networks = set(), []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            domains.add(entry)
    return domains, networks


@lru_cache(maxsize=8)
def load_lists(
    top_sites_file: str = "", sinkholes_file: str = "", directory: str = ""
) -> FilterLists:
    base = Path(directory) if directory else FILTER_DIR
    top_domains, top_nets = _split_ips(
        _read_lines(Path(top_sites_file) if top_sites_file else base / "top_sites.txt")
    )
    benign_domains, benign_nets = _split_ips(_read_lines(base / "benign_ips.txt"))
    sink_domains, sink_nets = _split_ips(
        _read_lines(Path(sinkholes_file) if sinkholes_file else base / "sinkholes.txt")
    )
    return FilterLists(
        top_sites=frozenset(top_domains),
        sinkhole_domains=frozenset(sink_domains),
        benign_hashes=frozenset(_read_lines(base / "known_benign_hashes.txt")),
        ip_networks=tuple(top_nets + benign_nets),
        sinkhole_networks=tuple(sink_nets),
    )


def _on_list(host: str, entries: frozenset[str]) -> bool:
    """True if host or any parent domain is listed."""
    parts = host.split(".")
    return any(".".join(parts[i:]) in entries for i in range(len(parts) - 1))


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _ip_reason(address: str, lists: FilterLists, demo: bool = False) -> str | None:
    ip = ipaddress.ip_address(address)
    if any(ip in net for net in lists.sinkhole_networks):
        return "known sinkhole"
    if demo and any(ip in net for net in DOCUMENTATION_NETWORKS):
        return None  # sample data is written with documentation addresses on purpose
    if not ip.is_global:
        return "private or reserved address"
    if any(ip in net for net in lists.ip_networks):
        return "well-known benign service"
    return None


def _domain_reason(host: str, lists: FilterLists, demo: bool = False) -> str | None:
    reserved = host.endswith(RESERVED_SUFFIXES) or _on_list(host, frozenset(RESERVED_DOMAINS))
    if reserved and not demo:
        return "reserved or internal name"
    if _on_list(host, lists.sinkhole_domains):
        return "known sinkhole"
    if _on_list(host, lists.top_sites):
        return "top site"
    return None


def filter_reason(ioc: ExtractedIoc, lists: FilterLists, demo: bool = False) -> str | None:
    """Why this indicator should be dropped, or ``None`` to keep it."""
    kind, value = ioc.type, ioc.value
    if kind in (IocType.IPV4, IocType.IPV6):
        return _ip_reason(value, lists, demo)
    if kind is IocType.DOMAIN:
        return _domain_reason(value, lists, demo)
    if kind is IocType.EMAIL:
        return _domain_reason(value.rsplit("@", 1)[1], lists, demo)
    if kind is IocType.URL:
        parts = urlsplit(value)
        host = parts.hostname or ""
        if _is_ip(host):
            return _ip_reason(host, lists, demo)
        reason = _domain_reason(host, lists, demo)
        if reason == "top site":
            # A full URL on a big site can be a hosted payload. Only the bare site is noise.
            bare = parts.path in ("", "/") and not parts.query
            return reason if bare else None
        return reason
    if kind in (IocType.MD5, IocType.SHA1, IocType.SHA256) and value in lists.benign_hashes:
        return "known benign hash"
    return None


def apply_filters(
    iocs: list[ExtractedIoc], lists: FilterLists, demo: bool = False
) -> tuple[list[ExtractedIoc], dict[str, int]]:
    """Split indicators into kept ones and a count of what was dropped, by reason.

    ``demo=True`` lets documentation addresses and example.* names through, because
    sample data is written with them on purpose.
    """
    kept: list[ExtractedIoc] = []
    dropped: dict[str, int] = {}
    for ioc in iocs:
        reason = filter_reason(ioc, lists, demo)
        if reason is None:
            kept.append(ioc)
        else:
            dropped[reason] = dropped.get(reason, 0) + 1
    return kept, dropped


__all__ = ["FilterLists", "apply_filters", "filter_reason", "load_lists", "registrable_domain"]
