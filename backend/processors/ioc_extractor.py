"""Find and validate indicators of compromise in untrusted text.

Everything here is pure string work. Nothing is fetched, resolved or executed, and
every candidate is validated before it is returned. Defanged forms (``hxxp``,
``[.]``, ``[at]``) are refanged first, and each result remembers whether it was.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

import tldextract

# Hard limits so hostile input cannot make extraction slow or huge.
MAX_TEXT_CHARS = 500_000
MAX_IOCS_PER_TEXT = 5_000


class IocType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    CVE = "cve"
    BTC = "btc"


@dataclass(frozen=True)
class ExtractedIoc:
    type: IocType
    value: str  # normalised
    start: int  # offsets into the text that was searched (after refanging)
    end: int
    defanged: bool = False


# --- refanging -------------------------------------------------------------------------

_REFANG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhxxp(s?)(?=\s*(?:://|\[:\]|\[://\]))", re.I), r"http\1"),
    (re.compile(r"\bhxxp(s?)(?=\s*:)", re.I), r"http\1"),
    (re.compile(r"\bfxp(s?)(?=\s*:)", re.I), r"ftp\1"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"[\[\(\{]\s*\.\s*[\]\)\}]"), "."),
    (re.compile(r"[\[\(\{]\s*dot\s*[\]\)\}]", re.I), "."),
    (re.compile(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", re.I), "@"),
)


def refang(text: str) -> str:
    """Turn ``hxxps://evil[.]example`` into ``https://evil.example``."""
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


# --- validators ------------------------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def valid_base58check_btc(address: str) -> bool:
    number = 0
    for char in address:
        index = _B58.find(char)
        if index < 0:
            return False
        number = number * 58 + index
    raw = number.to_bytes(25, "big") if number.bit_length() <= 200 else b""
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):  # P2PKH and P2SH
        return False
    checksum = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return checksum == raw[21:]


def _bech32_polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit in range(5):
            check ^= generator[bit] if (top >> bit) & 1 else 0
    return check


def valid_bech32_btc(address: str) -> bool:
    if address != address.lower() and address != address.upper():
        return False  # mixed case is invalid
    address = address.lower()
    if not address.startswith("bc1") or not 14 <= len(address) <= 90:
        return False
    data_part = address[3:]
    if any(char not in _BECH32 for char in data_part):
        return False
    data = [_BECH32.index(char) for char in data_part]
    values = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"] + data
    constant = _bech32_polymod(values)
    witness_version = data[0]
    if witness_version == 0:
        return constant == 1 and len(data_part) in (39, 59)  # bech32
    return constant == 0x2BC830A3  # bech32m for version 1 and above


@lru_cache(maxsize=1)
def _tld_extractor() -> tldextract.TLDExtract:
    # suffix_list_urls=() keeps this offline: it uses the list bundled with the package.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(host: str) -> str:
    parts = _tld_extractor()(host)
    return f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else ""


def valid_domain(host: str) -> bool:
    if not host or len(host) > 253 or host.startswith(("-", ".")) or ".." in host:
        return False
    labels = host.split(".")
    if len(labels) < 2 or any(not 1 <= len(label) <= 63 for label in labels):
        return False
    parts = _tld_extractor()(host)
    # is_private=False: only real public suffixes count, not "blogspot.com" as a TLD.
    return bool(parts.domain and parts.suffix and not host.replace(".", "").isdigit())


# A few real top-level domains double as file extensions. Without a defanged marker or a
# URL around them, "install.sh" or "README.md" are far more likely to be file names.
FILE_LIKE_TLDS = frozenset({"sh", "py", "md", "js", "zip", "mov", "rs", "pl", "cc", "so", "bat"})


# --- normalisers -----------------------------------------------------------------------


def normalise_domain(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def normalise_ip(value: str) -> tuple[IocType, str] | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return IocType.IPV4, str(ip.ipv4_mapped)
    return (IocType.IPV4 if ip.version == 4 else IocType.IPV6), ip.compressed


def normalise_url(value: str) -> str | None:
    value = value.strip()
    if not value or len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https", "ftp") or not host:
        return None
    is_ip = normalise_ip(host) is not None
    if not is_ip:
        host = normalise_domain(host)
        if not valid_domain(host):
            return None
    shown_host = f"[{host}]" if ":" in host else host
    default = {"http": 80, "https": 443, "ftp": 21}[scheme]
    netloc = shown_host if port in (None, default) else f"{shown_host}:{port}"
    if parts.username:
        userinfo = parts.username + (f":{parts.password}" if parts.password else "")
        netloc = f"{userinfo}@{netloc}"
    return urlunsplit((scheme, netloc, parts.path, parts.query, ""))  # fragment dropped


# --- candidate patterns ----------------------------------------------------------------

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\\^{}|]{3,2048}", re.I)
_URL_TRAILING = ".,;:!?)]}>'\""
# "10.1.2.0/24" is a whole network, so it is skipped instead of being read as one address.
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d|/\d{1,2}(?![\w.]))")
_IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4})(?![\w:]|\.\d)"
)
_DOMAIN = re.compile(
    r"(?<![\w.@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,10}[a-zA-Z]{2,24}(?![\w-])"
)
_HASHES = (
    (IocType.SHA256, re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
    (IocType.SHA1, re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")),
    (IocType.MD5, re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
)
_CVE = re.compile(r"(?<![\w-])CVE-(\d{4})-(\d{4,7})(?![\w-])", re.I)
_BTC_LEGACY = re.compile(r"(?<![0-9A-Za-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![0-9A-Za-z])")
_BTC_BECH32 = re.compile(r"(?<![0-9A-Za-z])(?:bc1|BC1)[0-9A-Za-z]{11,87}(?![0-9A-Za-z])")
_EMAIL_LOCAL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}$")
_EMAIL_DOMAIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,250}[A-Za-z0-9])?")


def _is_plausible_hash(value: str) -> bool:
    # Real hashes mix digits and letters. This drops long numeric IDs and "aaaa…" runs.
    lowered = value.lower()
    return (
        any(c.isdigit() for c in lowered)
        and any(c in "abcdef" for c in lowered)
        and (len(set(lowered)) > 4)
    )


class _Taken:
    """Tracks character ranges already claimed by a more specific match."""

    def __init__(self) -> None:
        self._ranges: list[tuple[int, int]] = []

    def add(self, start: int, end: int) -> None:
        self._ranges.append((start, end))

    def overlaps(self, start: int, end: int) -> bool:
        return any(start < b and a < end for a, b in self._ranges)


def extract_iocs(
    text: str,
    *,
    max_iocs: int = MAX_IOCS_PER_TEXT,
) -> list[ExtractedIoc]:
    """Return validated, de-duplicated indicators in order of appearance.

    The offsets point into ``refang(text)``, which is what callers should keep for
    evidence snippets (see :func:`refanged_text`).
    """
    if not text:
        return []
    text = text[:MAX_TEXT_CHARS]
    plain = refang(text)
    defanged_text = plain != text
    found: list[ExtractedIoc] = []
    taken = _Taken()
    seen: set[tuple[IocType, str]] = set()

    def keep(kind: IocType, value: str, start: int, end: int, *, claim: bool = True) -> None:
        if len(found) >= max_iocs or (kind, value) in seen:
            return
        seen.add((kind, value))
        found.append(
            ExtractedIoc(
                kind,
                value,
                start,
                end,
                defanged_text and _span_was_defanged(text, plain, start, end),
            )
        )
        if claim:
            taken.add(start, end)

    # 1. URLs. The host is also reported as its own indicator.
    for match in _URL.finditer(plain):
        raw = match.group(0).rstrip(_URL_TRAILING)
        start, end = match.start(), match.start() + len(raw)
        normalised = normalise_url(raw)
        if normalised is None:
            continue
        keep(IocType.URL, normalised, start, end)
        host = urlsplit(normalised).hostname or ""
        ip = normalise_ip(host)
        if ip:
            keep(ip[0], ip[1], start, end, claim=False)
        else:
            keep(IocType.DOMAIN, host, start, end, claim=False)

    # 2. E-mail addresses, found by locating '@' and looking a bounded distance each way.
    for at in (m.start() for m in re.finditer("@", plain)):
        if len(found) >= max_iocs:
            break
        local = _EMAIL_LOCAL.search(plain[max(0, at - 64) : at])
        domain = _EMAIL_DOMAIN.match(plain[at + 1 : at + 256])
        if not local or not domain:
            continue
        host = normalise_domain(domain.group(0))
        if not valid_domain(host):
            # Trim trailing junk such as a sentence-ending dot already handled by the regex.
            continue
        start, end = at - len(local.group(0)), at + 1 + len(domain.group(0))
        if taken.overlaps(start, end):
            continue
        keep(IocType.EMAIL, f"{local.group(0).lower()}@{host}", start, end)
        keep(IocType.DOMAIN, host, at + 1, end, claim=False)

    # 3. CVE ids, hashes and wallets: fixed shapes that cannot be confused with the rest.
    for match in _CVE.finditer(plain):
        year = int(match.group(1))
        if 1999 <= year <= 2100 and not taken.overlaps(match.start(), match.end()):
            keep(IocType.CVE, f"CVE-{year}-{match.group(2)}", match.start(), match.end())
    for kind, pattern in _HASHES:
        for match in pattern.finditer(plain):
            if not taken.overlaps(match.start(), match.end()) and _is_plausible_hash(
                match.group(0)
            ):
                keep(kind, match.group(0).lower(), match.start(), match.end())
    for match in _BTC_LEGACY.finditer(plain):
        if not taken.overlaps(match.start(), match.end()) and valid_base58check_btc(match.group(0)):
            keep(IocType.BTC, match.group(0), match.start(), match.end())
    for match in _BTC_BECH32.finditer(plain):
        if not taken.overlaps(match.start(), match.end()) and valid_bech32_btc(match.group(0)):
            keep(IocType.BTC, match.group(0).lower(), match.start(), match.end())

    # 4. IP addresses.
    for match in _IPV4.finditer(plain):
        if taken.overlaps(match.start(), match.end()):
            continue
        ip = normalise_ip(match.group(0))
        if ip:
            keep(ip[0], ip[1], match.start(), match.end())
    for match in _IPV6.finditer(plain):
        if taken.overlaps(match.start(), match.end()) or match.group(0).count(":") < 2:
            continue
        ip = normalise_ip(match.group(0))
        if ip:
            keep(ip[0], ip[1], match.start(), match.end())

    # 5. Bare domains last, and only with a real public suffix.
    for match in _DOMAIN.finditer(plain):
        if taken.overlaps(match.start(), match.end()):
            continue
        host = normalise_domain(match.group(0))
        if not valid_domain(host):
            continue
        suffix = host.rsplit(".", 1)[-1]
        was_defanged = defanged_text and _span_was_defanged(text, plain, match.start(), match.end())
        if suffix in FILE_LIKE_TLDS and not was_defanged:
            continue
        keep(IocType.DOMAIN, host, match.start(), match.end())

    found.sort(key=lambda ioc: ioc.start)
    return found


def refanged_text(text: str) -> str:
    """The exact string the offsets from :func:`extract_iocs` refer to."""
    return refang(text[:MAX_TEXT_CHARS])


def _span_was_defanged(original: str, refanged: str, start: int, end: int) -> bool:
    """True if the refanged span cannot be found verbatim in the original text."""
    return refanged[start:end] not in original
