"""The confidence score (0-100) and the breakdown that explains it.

Four parts, each between 0 and 1, then a weighted sum:

* source reliability: the Admiralty letters of the independent sources that reported it
* corroboration: how many independent sources reported it
* recency: the decay curve for this indicator type, measured from the last sighting
* enrichment: what outside providers said (only counted when we actually have answers)

A part with no data is left out and the others share its weight, so an indicator that has
never been enriched is not punished for it. CVEs also get a bonus for being in the CISA
KEV list and for a high EPSS score. Every number goes into ``components`` so the API can
show the working.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.database.models import (
    Enrichment,
    IntelligenceRecord,
    Observable,
    ObservableSighting,
    ScoreBreakdown,
    Source,
)
from backend.scoring.decay import KEV_SLOWDOWN, decay_factor, half_life_days
from backend.scoring.grades import GRADE_MEANING, GRADE_VALUE, publisher, source_grade

FORMULA_VERSION = "1"
DEFAULT_WEIGHTS: dict[str, float] = {
    "reliability": 0.35,
    "corroboration": 0.25,
    "recency": 0.20,
    "enrichment": 0.20,
}
CORROBORATION = {1: 0.20, 2: 0.55, 3: 0.75, 4: 0.90}
KEV_BONUS = 15
EPSS_MAX_BONUS = 10
HISTORY_LIMIT = 50


@dataclass
class SourceView:
    id: int
    name: str
    grade: str
    grade_origin: str
    sightings: int
    publisher: str = ""


@dataclass
class ScoreResult:
    score: int
    components: dict[str, Any]
    sources: list[SourceView] = field(default_factory=list)


def independent_sources(session: Session, observable_id: int) -> list[SourceView]:
    """Sources that reported this indicator, counting a reposted copy only once.

    A record whose text is identical to an earlier record from another source is marked
    ``duplicate_of`` when ingested. Those are reposts, so they do not count as agreement.
    """
    rows = session.execute(
        select(Source, ObservableSighting.id)
        .join(ObservableSighting, ObservableSighting.source_id == Source.id)
        .join(IntelligenceRecord, IntelligenceRecord.event_id == ObservableSighting.event_id)
        .where(
            ObservableSighting.observable_id == observable_id,
            IntelligenceRecord.duplicate_of.is_(None),
        )
    ).all()
    views: dict[int, SourceView] = {}
    for source, _ in rows:
        view = views.get(source.id)
        if view is None:
            letter, origin = source_grade(source)
            view = views[source.id] = SourceView(
                source.id, source.source_name, letter, origin, 0, publisher(source)
            )
        view.sightings += 1
    return sorted(views.values(), key=lambda v: v.id)


def _enrichment_signal(provider: str, data: dict[str, Any]) -> tuple[float, str] | None:
    """Turn one provider answer into (0..1, reason). ``None`` means it says nothing useful."""

    def num(key: str) -> float | None:
        value = data.get(key)
        return (
            float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None
        )

    if provider == "abuseipdb":
        confidence = num("abuse_confidence")
        if confidence is not None:
            return confidence / 100.0, f"AbuseIPDB confidence {int(confidence)}%"
    elif provider == "virustotal":
        malicious, suspicious = num("malicious"), num("suspicious")
        if malicious is not None:
            engines = malicious + (suspicious or 0)
            return min(1.0, engines / 10.0), f"VirusTotal: {int(malicious)} malicious engines"
    elif provider == "whois_age":
        if data.get("newly_registered") is True:
            return 0.8, "domain registered in the last 30 days"
        if data.get("age_days") is not None:
            return 0.1, "domain is older than 30 days"
    return None


def _enrichment_component(rows: list[Enrichment]) -> dict[str, Any] | None:
    signals: list[dict[str, Any]] = []
    for row in rows:
        if row.status != "ok":
            continue
        signal = _enrichment_signal(row.provider, row.data or {})
        if signal is not None:
            signals.append(
                {"provider": row.provider, "value": round(signal[0], 3), "why": signal[1]}
            )
    if not signals:
        return None
    # The strongest signal leads, so one clean answer cannot hide a bad one.
    return {"value": max(float(s["value"]) for s in signals), "signals": signals}


def _cve_boost(rows: list[Enrichment]) -> tuple[int, list[str]]:
    bonus = 0
    reasons: list[str] = []
    for row in rows:
        data = row.data or {}
        if row.provider == "kev" and row.status == "ok" and data.get("in_kev") is True:
            bonus += KEV_BONUS
            reasons.append(
                f"+{KEV_BONUS}: listed in the CISA Known Exploited Vulnerabilities catalog"
            )
        if row.provider == "epss" and row.status == "ok":
            epss = data.get("epss")
            if isinstance(epss, int | float) and not isinstance(epss, bool) and epss > 0:
                points = round(min(1.0, float(epss)) * EPSS_MAX_BONUS)
                if points:
                    bonus += points
                    reasons.append(f"+{points}: EPSS exploitation probability {float(epss):.2f}")
    return bonus, reasons


def compute_score(
    session: Session,
    observable: Observable,
    now: datetime,
    *,
    weights: dict[str, float] | None = None,
    half_lives: dict[str, float] | None = None,
) -> ScoreResult:
    weights = {**DEFAULT_WEIGHTS, **(weights or {})}
    sources = independent_sources(session, observable.id)
    enrichments = list(
        session.scalars(select(Enrichment).where(Enrichment.observable_id == observable.id))
    )

    components: dict[str, Any] = {}
    if sources:
        mean = sum(GRADE_VALUE[s.grade] for s in sources) / len(sources)
        components["reliability"] = {
            "value": round(mean, 3),
            "detail": [
                f"{s.name}: grade {s.grade} ({GRADE_MEANING[s.grade]}, {s.grade_origin})"
                for s in sources
            ],
        }
    else:
        components["reliability"] = None
    n = len({s.publisher for s in sources})
    components["corroboration"] = {
        "value": CORROBORATION.get(n, 1.0 if n > 4 else 0.0),
        "detail": [f"{n} independent source(s)"],
    }

    kev = any(e.provider == "kev" and (e.data or {}).get("in_kev") is True for e in enrichments)
    life = half_life_days(observable.obs_type, half_lives)
    if observable.obs_type == "cve" and kev:
        life *= KEV_SLOWDOWN
    factor = decay_factor(observable.last_seen, now, life)
    age_days = max(0.0, (now - observable.last_seen).total_seconds()) / 86400.0
    components["recency"] = {
        "value": round(factor, 3),
        "detail": [f"last seen {age_days:.1f} days ago; half-life {life:g} days"],
    }
    components["enrichment"] = _enrichment_component(enrichments)

    used = {k: weights[k] for k, v in components.items() if v is not None and weights.get(k, 0) > 0}
    total_weight = sum(used.values()) or 1.0
    base = 0.0
    for name, weight in used.items():
        share = weight / total_weight
        components[name]["weight"] = round(share, 3)
        components[name]["points"] = round(100 * share * components[name]["value"], 1)
        base += 100 * share * components[name]["value"]
    for name, value in components.items():
        if value is None:
            components[name] = {"value": None, "weight": 0, "points": 0, "detail": ["no data"]}

    boost = 0
    reasons: list[str] = []
    if observable.obs_type == "cve":
        boost, reasons = _cve_boost(enrichments)
    # Boosts only apply while the indicator is still fresh, so an old CVE is not pinned high.
    boost = round(boost * factor)
    components["cve_boost"] = {
        "points": boost,
        "detail": reasons or ["not a CVE or no KEV/EPSS data"],
    }
    score = int(max(0, min(100, round(base + boost))))
    components["base"] = round(base, 1)
    return ScoreResult(score, components, sources)


def rescore(
    session: Session,
    observable: Observable,
    now: datetime,
    *,
    weights: dict[str, float] | None = None,
    half_lives: dict[str, float] | None = None,
) -> ScoreResult:
    """Compute, cache on the observable, and add a history row when the score moved."""
    result = compute_score(session, observable, now, weights=weights, half_lives=half_lives)
    last = session.scalar(
        select(ScoreBreakdown)
        .where(ScoreBreakdown.observable_id == observable.id)
        .order_by(ScoreBreakdown.id.desc())
        .limit(1)
    )
    if last is not None and last.score == result.score:
        # Same score: keep one row but refresh its working so the explanation stays current.
        last.components = result.components
        last.computed_at = now
        last.formula_version = FORMULA_VERSION
    else:
        session.add(
            ScoreBreakdown(
                observable_id=observable.id,
                score=result.score,
                formula_version=FORMULA_VERSION,
                components=result.components,
                computed_at=now,
                is_demo=observable.is_demo,
            )
        )
        old = list(
            session.scalars(
                select(ScoreBreakdown.id)
                .where(ScoreBreakdown.observable_id == observable.id)
                .order_by(ScoreBreakdown.id.desc())
                .offset(HISTORY_LIMIT)
            )
        )
        if old:
            session.execute(delete(ScoreBreakdown).where(ScoreBreakdown.id.in_(old)))
    observable.confidence = result.score
    observable.scored_at = now
    return result
