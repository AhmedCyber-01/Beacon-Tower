"""Time decay. Each indicator type has its own half-life, in days.

An address that was bad last week is probably still bad; one that was bad two years ago
is probably someone else's now. A hash never changes meaning, so it decays slowly.
"""

from __future__ import annotations

from datetime import datetime

DEFAULT_HALF_LIFE_DAYS: dict[str, float] = {
    "ipv4": 14.0,
    "ipv6": 14.0,
    "domain": 30.0,
    "url": 14.0,
    "email": 60.0,
    "md5": 180.0,
    "sha1": 180.0,
    "sha256": 180.0,
    "cve": 365.0,
    "btc": 365.0,
}
FALLBACK_HALF_LIFE_DAYS = 30.0
# A CVE that is on the CISA KEV list is being exploited, so it fades at a quarter of the speed.
KEV_SLOWDOWN = 4.0


def half_life_days(obs_type: str, overrides: dict[str, float] | None = None) -> float:
    table = {**DEFAULT_HALF_LIFE_DAYS, **(overrides or {})}
    value = table.get(obs_type, FALLBACK_HALF_LIFE_DAYS)
    return value if value > 0 else FALLBACK_HALF_LIFE_DAYS


def decay_factor(last_seen: datetime, now: datetime, half_life: float) -> float:
    """1.0 when seen just now, 0.5 after one half-life, and so on."""
    age_days = max(0.0, (now - last_seen).total_seconds()) / 86400.0
    return float(0.5 ** (age_days / half_life))
