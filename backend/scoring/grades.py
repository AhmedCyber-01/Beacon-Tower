"""Admiralty-style source reliability letters (A to F).

The NATO/Admiralty scale rates the *source*: A completely reliable ... E unreliable,
F reliability cannot be judged. Operators can set a letter per source. When they have
not, it is derived from ``base_reliability`` so a fresh install still scores sensibly.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from backend.database.models import Source

GRADES = ("A", "B", "C", "D", "E", "F")
# What each letter is worth in the score. F ("cannot be judged") is deliberately low but
# above E: an unknown source is less trusted than a good one, yet not known to be bad.
GRADE_VALUE: dict[str, float] = {"A": 0.95, "B": 0.80, "C": 0.60, "D": 0.40, "E": 0.15, "F": 0.25}
GRADE_MEANING: dict[str, str] = {
    "A": "completely reliable",
    "B": "usually reliable",
    "C": "fairly reliable",
    "D": "not usually reliable",
    "E": "unreliable",
    "F": "reliability cannot be judged",
}


def grade_from_rating(rating: float) -> str:
    """Map a 0-1 rating onto A-E. F is never derived, only chosen by an operator."""
    if rating >= 0.85:
        return "A"
    if rating >= 0.70:
        return "B"
    if rating >= 0.55:
        return "C"
    if rating >= 0.40:
        return "D"
    return "E"


def publisher(source: Source) -> str:
    """Who is behind a source. Two CISA feeds repeating each other is not a second opinion."""
    parts = urlsplit(source.base_url)
    if not source.is_demo and (
        parts.hostname == "www.cisa.gov" or parts.path.lower().startswith("/cisagov/")
    ):
        return "CISA"
    return f"source {source.id}"


def source_grade(source: Source) -> tuple[str, str]:
    """Return (letter, origin) where origin says whether it was set or derived."""
    if source.admiralty_grade in GRADES:
        return source.admiralty_grade, "set by operator"
    return grade_from_rating(source.base_reliability), "derived from base_reliability"
