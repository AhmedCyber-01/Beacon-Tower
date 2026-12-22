"""Build STIX 2.1 bundles from stored observables, entities and records.

Ids are derived from the content (UUIDv5), so exporting the same indicator twice gives
the same object id and downstream tools can de-duplicate. Anything that came from demo
sources is excluded unless asked for, and is then labelled ``demo-data`` everywhere.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import stix2
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import (
    AttackMapping,
    Enrichment,
    Entity,
    EntityLink,
    EntityMention,
    IntelligenceRecord,
    Observable,
    ObservableSighting,
)
from backend.processors.ioc_extractor import IocType
from backend.scoring.attack import load_techniques
from backend.security.sanitizer import clean_text, defang

STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
NAMESPACE = uuid.UUID("6f4c8c3e-52b1-4f7e-9a3c-0b9f2f6f4e11")
MAX_OBSERVABLES = 5000
DEMO_LABEL = "demo-data"
EXPORTABLE_TYPES = {t.value for t in IocType}


def stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{key}')}"


def escape_pattern(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator_pattern(kind: str, value: str) -> str | None:
    v = escape_pattern(value)
    return {
        IocType.IPV4.value: f"[ipv4-addr:value = '{v}']",
        IocType.IPV6.value: f"[ipv6-addr:value = '{v}']",
        IocType.DOMAIN.value: f"[domain-name:value = '{v}']",
        IocType.URL.value: f"[url:value = '{v}']",
        IocType.EMAIL.value: f"[email-addr:value = '{v}']",
        IocType.MD5.value: f"[file:hashes.MD5 = '{v}']",
        IocType.SHA1.value: f"[file:hashes.'SHA-1' = '{v}']",
        IocType.SHA256.value: f"[file:hashes.'SHA-256' = '{v}']",
        IocType.BTC.value: f"[x-btc-wallet:address = '{v}']",  # STIX 2.1 has no wallet SCO
    }.get(kind)


def _identity() -> stix2.Identity:
    return stix2.Identity(
        id=stix_id("identity", "beacon-tower"),
        name="Beacon-Tower",
        identity_class="system",
        created=datetime(2026, 1, 1, tzinfo=UTC),
        modified=datetime(2026, 1, 1, tzinfo=UTC),
    )


def _common(identity_id: str, created: datetime, modified: datetime, demo: bool) -> dict[str, Any]:
    props: dict[str, Any] = {
        "created_by_ref": identity_id,
        "created": created,
        "modified": max(created, modified),
        "allow_custom": True,
    }
    if demo:
        props["labels"] = [DEMO_LABEL]
        props["x_beacon_tower_demo"] = True
    return props


def _label(text: str, demo: bool) -> str:
    return f"DEMO DATA: {text}" if demo else text


def _enrichment_props(rows: list[Enrichment]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for row in rows:
        if row.status == "ok":
            out[f"x_beacon_tower_{row.provider}"] = row.data
    return out


def build_bundle(
    session: Session,
    *,
    include_demo: bool = False,
    since: datetime | None = None,
    types: set[str] | None = None,
    limit: int = 1000,
) -> dict[str, Any]:
    limit = max(1, min(limit, MAX_OBSERVABLES))
    wanted = (types or EXPORTABLE_TYPES) & EXPORTABLE_TYPES
    query = select(Observable).where(Observable.obs_type.in_(wanted))
    if not include_demo:
        query = query.where(Observable.is_demo.is_(False))
    if since:
        query = query.where(Observable.last_seen >= since)
    observables = list(
        session.scalars(query.order_by(Observable.last_seen.desc(), Observable.id).limit(limit))
    )

    identity = _identity()
    objects: list[Any] = [identity]
    ids_by_observable: dict[int, str] = {}

    enrichments: dict[int, list[Enrichment]] = {}
    if observables:
        for row in session.scalars(
            select(Enrichment).where(Enrichment.observable_id.in_([o.id for o in observables]))
        ):
            enrichments.setdefault(row.observable_id, []).append(row)

    for obs in observables:
        common = _common(identity.id, obs.first_seen, obs.last_seen, obs.is_demo)
        extra = {
            "x_beacon_tower_source_count": obs.source_count,
            **_enrichment_props(enrichments.get(obs.id, [])),
        }
        if obs.confidence is not None:
            extra["confidence"] = obs.confidence  # STIX defines confidence as 0-100
        if obs.obs_type == IocType.CVE.value:
            sid = stix_id("vulnerability", obs.value)
            objects.append(
                stix2.Vulnerability(
                    id=sid,
                    name=_label(obs.value, obs.is_demo),
                    external_references=[{"source_name": "cve", "external_id": obs.value}],
                    **common,
                    **extra,
                )
            )
        else:
            pattern = indicator_pattern(obs.obs_type, obs.value)
            if pattern is None:
                continue
            sid = stix_id("indicator", f"{obs.obs_type}:{obs.value}")
            shown = (
                defang(obs.value)
                if obs.obs_type in ("url", "domain", "ipv4", "ipv6")
                else obs.value
            )
            objects.append(
                stix2.Indicator(
                    id=sid,
                    name=_label(f"{obs.obs_type}: {shown}", obs.is_demo),
                    pattern=pattern,
                    pattern_type="stix",
                    valid_from=obs.first_seen,
                    indicator_types=["unknown"],
                    **common,
                    **extra,
                )
            )
        ids_by_observable[obs.id] = sid

    # Reports: one per record that mentions at least one exported object.
    refs_by_event: dict[str, set[str]] = {}
    if ids_by_observable:
        for observable_id, event_id in session.execute(
            select(ObservableSighting.observable_id, ObservableSighting.event_id).where(
                ObservableSighting.observable_id.in_(list(ids_by_observable))
            )
        ):
            refs_by_event.setdefault(event_id, set()).add(ids_by_observable[observable_id])

    entity_ids: dict[int, str] = {}
    links: list[EntityLink] = []
    if ids_by_observable:
        links = list(
            session.scalars(
                select(EntityLink).where(EntityLink.observable_id.in_(list(ids_by_observable)))
            )
        )
    if refs_by_event or links:
        mentions = (
            session.execute(
                select(EntityMention.entity_id, EntityMention.event_id).where(
                    EntityMention.event_id.in_(list(refs_by_event))
                )
            ).all()
            if refs_by_event
            else []
        )
        wanted_entities = {m[0] for m in mentions} | {
            link.entity_id for link in links if link.entity_id is not None
        }
        for entity in session.scalars(select(Entity).where(Entity.id.in_(wanted_entities or {0}))):
            if entity.is_demo and not include_demo:
                continue
            common = _common(identity.id, entity.first_seen, entity.last_seen, entity.is_demo)
            if entity.kind == "malware":
                sid = stix_id("malware", entity.name)
                objects.append(
                    stix2.Malware(
                        id=sid,
                        name=_label(entity.name, entity.is_demo),
                        is_family=True,
                        aliases=entity.aliases or None,
                        **common,
                    )
                )
            elif entity.kind == "campaign":
                sid = stix_id("campaign", entity.name)
                objects.append(
                    stix2.Campaign(
                        id=sid,
                        name=_label(entity.name, entity.is_demo),
                        aliases=entity.aliases or None,
                        **common,
                    )
                )
            else:
                sid = stix_id("threat-actor", entity.name)
                objects.append(
                    stix2.ThreatActor(
                        id=sid,
                        name=_label(entity.name, entity.is_demo),
                        aliases=entity.aliases or None,
                        **common,
                    )
                )
            entity_ids[entity.id] = sid
        for entity_id, event_id in mentions:
            if entity_id in entity_ids:
                refs_by_event[event_id].add(entity_ids[entity_id])

    if refs_by_event:
        records = session.scalars(
            select(IntelligenceRecord).where(IntelligenceRecord.event_id.in_(list(refs_by_event)))
        )
        for record in records:
            demo = _record_is_demo(session, record)
            if demo and not include_demo:
                continue
            common = _common(identity.id, record.collected_at, record.last_seen_at, demo)
            report = stix2.Report(
                id=stix_id("report", record.event_id),
                name=_label(clean_text(record.title, 200, single_line=True), demo),
                description=clean_text(record.description, 2000) or None,
                report_types=["threat-report"],
                published=record.published_at or record.collected_at,
                object_refs=sorted(refs_by_event[record.event_id]),
                external_references=[{"source_name": record.source_name, "url": record.source_url}],
                **common,
            )
            objects.append(report)

    _add_relationships(
        session, objects, identity.id, links, ids_by_observable, entity_ids, include_demo
    )

    bundle = stix2.Bundle(objects=objects, allow_custom=True)
    return json.loads(bundle.serialize())


def _record_is_demo(session: Session, record: IntelligenceRecord) -> bool:
    from backend.database.models import Source

    source = session.get(Source, record.source_id)
    return bool(source and source.is_demo)


def _relationship(
    identity_id: str,
    kind: str,
    source_ref: str,
    target_ref: str,
    *,
    start: datetime,
    stop: datetime | None,
    demo: bool,
    confidence: int | None = None,
    description: str = "",
) -> stix2.Relationship:
    props: dict[str, Any] = {}
    if stop:
        props["stop_time"] = stop
    if confidence is not None:
        props["confidence"] = confidence
    if description:
        props["description"] = description
    return stix2.Relationship(
        id=stix_id("relationship", f"{source_ref}|{kind}|{target_ref}"),
        relationship_type=kind,
        source_ref=source_ref,
        target_ref=target_ref,
        start_time=start,
        **_common(identity_id, start, start, demo),
        **props,
    )


def _add_relationships(
    session: Session,
    objects: list[Any],
    identity_id: str,
    links: list[EntityLink],
    ids_by_observable: dict[int, str],
    entity_ids: dict[int, str],
    include_demo: bool,
) -> None:
    """Indicator -> malware/actor/campaign/CVE links (only where 2+ sources agreed) and ATT&CK."""
    observables = {
        o.id: o
        for o in session.scalars(
            select(Observable).where(Observable.id.in_(list(ids_by_observable) or [0]))
        )
    }
    for link in links:
        if link.is_demo and not include_demo:
            continue
        source_ref = ids_by_observable.get(link.observable_id)
        if link.entity_id is not None:
            target_ref = entity_ids.get(link.entity_id)
            kind = "indicates"
        else:
            target_ref = ids_by_observable.get(link.target_observable_id or 0)
            kind = "related-to"
        if source_ref is None or target_ref is None:
            continue
        obs = observables.get(link.observable_id)
        objects.append(
            _relationship(
                identity_id,
                kind,
                source_ref,
                target_ref,
                start=link.valid_from,
                stop=link.valid_to,
                demo=link.is_demo,
                confidence=obs.confidence if obs else None,
                description=f"Co-mentioned by {link.source_count} independent sources",
            )
        )
    # ATT&CK: only techniques that a record reporting the indicator actually supports.
    techniques = load_techniques()
    indicator_ids = {
        oid: sid for oid, sid in ids_by_observable.items() if sid.startswith("indicator--")
    }
    if not indicator_ids or not techniques:
        return
    pairs = session.execute(
        select(ObservableSighting.observable_id, AttackMapping.technique_id)
        .join(AttackMapping, AttackMapping.event_id == ObservableSighting.event_id)
        .where(ObservableSighting.observable_id.in_(list(indicator_ids)))
        .distinct()
    ).all()
    patterns: dict[str, str] = {}
    for observable_id, technique_id in pairs:
        technique = techniques.get(technique_id)
        obs = observables.get(observable_id)
        if technique is None or obs is None:
            continue
        if technique_id not in patterns:
            patterns[technique_id] = stix_id("attack-pattern", technique_id)
            objects.append(
                stix2.AttackPattern(
                    id=patterns[technique_id],
                    name=technique.name,
                    external_references=[
                        {
                            "source_name": "mitre-attack",
                            "external_id": technique_id,
                            "url": "https://attack.mitre.org/techniques/"
                            + technique_id.replace(".", "/")
                            + "/",
                        }
                    ],
                    kill_chain_phases=[
                        {"kill_chain_name": "mitre-attack", "phase_name": technique.tactic}
                    ],
                    **_common(identity_id, obs.first_seen, obs.last_seen, False),
                )
            )
        objects.append(
            _relationship(
                identity_id,
                "indicates",
                indicator_ids[observable_id],
                patterns[technique_id],
                start=obs.first_seen,
                stop=None,
                demo=obs.is_demo,
                description="A report of this indicator described the technique",
            )
        )
