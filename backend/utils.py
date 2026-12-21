"""Small shared helpers."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_datetime(value: object) -> datetime | None:
    """Parse the date formats our sources use. Returns aware UTC or ``None``."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, (int, float)):
            parsed = datetime.fromtimestamp(value, tz=timezone.utc)
        else:
            text = str(value).strip()
            if not text or len(text) > 64:
                return None
            if re.fullmatch(r"\d{9,11}", text):
                parsed = datetime.fromtimestamp(int(text), tz=timezone.utc)
            else:
                text = re.sub(r"\s+(UTC|GMT)$", "+00:00", text)
                try:
                    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
                except ValueError:
                    parsed = parsedate_to_datetime(str(value).strip())
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError, IndexError):
        return None
    return parsed if 1970 <= parsed.year <= 2200 else None
