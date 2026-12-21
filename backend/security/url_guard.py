"""URL validation and SSRF protection.

A URL is fetched only if:
1. it is a well-formed http(s) URL with no embedded credentials,
2. its host is *exactly* on the allowlist and the port is permitted, and
3. every address the host resolves to is public (unless the operator marked the
   host as private, e.g. a self-hosted MISP). Link-local and cloud metadata
   addresses are always refused.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from backend.errors import BlockedURLError, TemporaryError

Resolver = Callable[[str, int], Awaitable[list[str]]]

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})*$")
_METADATA_ADDRESSES = {
    ipaddress.ip_address(a)
    for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254")
}


@dataclass(frozen=True)
class UrlPolicy:
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int] = frozenset({443})
    private_hosts: frozenset[str] = frozenset()
    http_hosts: frozenset[str] = frozenset()
    allow_loopback: bool = False


@dataclass(frozen=True)
class ValidatedURL:
    url: str
    scheme: str
    host: str
    port: int


def validate_url(url: str, policy: UrlPolicy) -> ValidatedURL:
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise BlockedURLError("URL is empty or too long")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise BlockedURLError("URL contains whitespace, control characters or backslashes")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise BlockedURLError("URL could not be parsed") from exc

    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise BlockedURLError(f"scheme '{scheme}' is not allowed")
    if "@" in parts.netloc:
        raise BlockedURLError("credentials in URLs are not allowed")
    host = (parts.hostname or "").lower()
    if not host or host.endswith(".") or "%" in host:
        raise BlockedURLError("URL has no usable host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.match(host):
            raise BlockedURLError("host name is not valid ASCII (use punycode)") from None
    if host.endswith(".onion"):
        raise BlockedURLError("onion addresses are only reachable through the isolated collector")
    if host not in policy.allowed_hosts:
        raise BlockedURLError(f"host '{host}' is not on the allowlist")
    if scheme == "http" and host not in policy.http_hosts:
        raise BlockedURLError(f"plain HTTP is not allowed for '{host}'")
    port = port if port is not None else (443 if scheme == "https" else 80)
    if port not in policy.allowed_ports:
        raise BlockedURLError(f"port {port} is not allowed")
    return ValidatedURL(url, scheme, host, port)


def check_address(address: str, host: str, policy: UrlPolicy) -> None:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in _METADATA_ADDRESSES or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise BlockedURLError(f"'{host}' resolves to a forbidden address")
    if ip.is_loopback:
        if policy.allow_loopback and host in policy.private_hosts:
            return
        raise BlockedURLError(f"'{host}' resolves to a loopback address")
    if not ip.is_global and host not in policy.private_hosts:
        raise BlockedURLError(f"'{host}' resolves to a non-public address")


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        info = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TemporaryError(f"DNS resolution failed for '{host}'") from exc
    return list(dict.fromkeys(entry[4][0] for entry in info))


async def resolve_and_check(
    target: ValidatedURL, policy: UrlPolicy, resolver: Resolver = system_resolver
) -> list[str]:
    addresses = await resolver(target.host, target.port)
    if not addresses:
        raise TemporaryError(f"'{target.host}' did not resolve")
    for address in addresses:  # one bad record is enough to refuse the host
        check_address(address, target.host, policy)
    return addresses


def is_valid_onion_v3(host: str) -> bool:
    """Verify length, alphabet, version byte and checksum of a v3 onion address."""
    host = host.lower()
    if not host.endswith(".onion"):
        return False
    label = host[: -len(".onion")].split(".")[-1]
    if not re.fullmatch(r"[a-z2-7]{56}", label):
        return False
    decoded = base64.b32decode(label.upper())
    pubkey, checksum, version = decoded[:32], decoded[32:34], decoded[34:]
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return version == b"\x03" and checksum == expected


def validate_onion_url(url: str, allowlist: frozenset[str]) -> str:
    if not isinstance(url, str) or len(url) > 2048 or "\\" in url:
        raise BlockedURLError("invalid onion URL")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in url):
        raise BlockedURLError("onion URL contains forbidden characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise BlockedURLError("onion URL could not be parsed") from exc
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or "@" in parts.netloc:
        raise BlockedURLError("onion URL must be http(s) without credentials")
    if port not in (None, 80, 443):
        raise BlockedURLError("onion URL port is not allowed")
    if not is_valid_onion_v3(host):
        raise BlockedURLError("not a valid v3 onion address")
    if host not in allowlist:
        raise BlockedURLError("onion address is not on the operator allowlist")
    return host
