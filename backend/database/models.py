"""SQLAlchemy models. Raw payloads and normalised records live in separate tables."""

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from backend.utils import utcnow


class UTCDateTime(TypeDecorator):
    """Store UTC and always hand back timezone-aware values (SQLite drops tzinfo)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime passed to database")
        return value.astimezone(UTC)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class Base(DeclarativeBase):
    pass


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Configuration record
    source_name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    polling_interval: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    authentication_method: Mapped[str] = mapped_column(String(40), default="none", nullable=False)
    last_successful_run: Mapped[datetime | None] = mapped_column(UTCDateTime)
    reliability_rating: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    # Sample data only. Anything derived from a demo source is labelled DEMO DATA.
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Module 3: Admiralty-style source reliability letter (A-F). ``None`` means "derive it
    # from base_reliability", so an operator only has to set it where they disagree.
    admiralty_grade: Mapped[str | None] = mapped_column(String(1))

    base_reliability: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    allowed_domains: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    options: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    cursor: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Operational state
    health: Mapped[str] = mapped_column(String(30), default="never_run", nullable=False)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error_type: Mapped[str | None] = mapped_column(String(60))
    last_error_message: Mapped[str | None] = mapped_column(Text)
    last_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_enqueued_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    next_allowed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    # Quota and rate limits
    rate_limit_limit: Mapped[int | None] = mapped_column(Integer)
    rate_limit_remaining: Mapped[int | None] = mapped_column(Integer)
    rate_limit_reset_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    daily_quota: Mapped[int | None] = mapped_column(Integer)
    quota_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    quota_date: Mapped[date | None] = mapped_column(Date)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, onupdate=utcnow, nullable=False
    )


class CollectionRun(Base):
    __tablename__ = "collection_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    trigger: Mapped[str] = mapped_column(String(20), default="manual", nullable=False)
    task_id: Mapped[str | None] = mapped_column(String(100))
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    fetched_count: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, default=0)
    unchanged_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0)
    http_requests: Mapped[int] = mapped_column(Integer, default=0)
    error_type: Mapped[str | None] = mapped_column(String(60))
    error_message: Mapped[str | None] = mapped_column(Text)

    source: Mapped[Source] = relationship()


class CollectionErrorLog(Base):
    __tablename__ = "collection_errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("collection_runs.id"), index=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    error_type: Mapped[str] = mapped_column(String(60), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    item_ref: Mapped[str | None] = mapped_column(String(600))
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)

    source: Mapped[Source] = relationship()


class RawDocument(Base):
    """Exactly what the source sent. Untrusted; never rendered, never executed."""

    __tablename__ = "raw_documents"
    __table_args__ = (UniqueConstraint("source_id", "external_id", "raw_hash"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    run_id: Mapped[int] = mapped_column(ForeignKey("collection_runs.id"), nullable=False)
    external_id: Mapped[str] = mapped_column(String(512), nullable=False)
    raw_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_body: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    content_type: Mapped[str] = mapped_column(String(20), nullable=False)
    source_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


class IntelligenceRecord(Base):
    """Normalised record. Plain text only."""

    __tablename__ = "intelligence_records"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id"),
        # At most one canonical record per content hash, even with parallel workers.
        Index(
            "uq_canonical_content",
            "content_hash",
            unique=True,
            sqlite_where=text("duplicate_of IS NULL"),
            postgresql_where=text("duplicate_of IS NULL"),
        ),
    )

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    source_name: Mapped[str] = mapped_column(String(120), nullable=False)
    external_id: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, index=True)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True, nullable=False)
    source_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    content_type: Mapped[str] = mapped_column(String(20), nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    extraction_status: Mapped[str] = mapped_column(String(20), nullable=False)

    duplicate_of: Mapped[str | None] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True
    )
    raw_document_id: Mapped[int] = mapped_column(ForeignKey("raw_documents.id"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    seen_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    # Truth of this individual claim. Only an analyst changes it; source rating never does.
    claim_status: Mapped[str] = mapped_column(String(20), default="unverified", nullable=False)
    # Module 2: the record revision that IOC and entity extraction last processed.
    # 0 means "never", and extraction runs again whenever revision moves past it.
    ioc_revision: Mapped[int] = mapped_column(Integer, default=0, nullable=False, index=True)
    # Module 3: the record revision that ATT&CK mapping last looked at.
    attack_revision: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False, server_default="0", index=True
    )

    source: Mapped[Source] = relationship(lazy="joined", viewonly=True)

    @property
    def is_demo(self) -> bool:
        """True for sample data. Every API response carries this so a UI can badge it."""
        return bool(self.source and self.source.is_demo)


class AnalystReview(Base):
    __tablename__ = "analyst_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True, nullable=False
    )
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    analyst: Mapped[str] = mapped_column(String(120), nullable=False)
    note: Mapped[str] = mapped_column(Text, default="")
    reviewed_revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ReliabilitySnapshot(Base):
    __tablename__ = "reliability_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    computed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    rating: Mapped[float] = mapped_column(Float, nullable=False)
    historical_accuracy: Mapped[float | None] = mapped_column(Float)
    availability: Mapped[float | None] = mapped_column(Float)
    duplicate_rate: Mapped[float | None] = mapped_column(Float)
    freshness: Mapped[float | None] = mapped_column(Float)
    confirmed_findings: Mapped[int] = mapped_column(Integer, default=0)
    refuted_findings: Mapped[int] = mapped_column(Integer, default=0)
    runs_sampled: Mapped[int] = mapped_column(Integer, default=0)
    last_successful_run: Mapped[datetime | None] = mapped_column(UTCDateTime)


class Observable(Base):
    """One indicator value (an IP, domain, hash, ...), deduplicated across all sources."""

    __tablename__ = "observables"
    __table_args__ = (
        UniqueConstraint("obs_type", "value"),
        Index("ix_observables_last_seen", "last_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    obs_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)  # normalised, never defanged
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    source_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    sighting_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    flags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    # True only while every sighting comes from a demo source.
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    # Module 3: the current score (0-100) and when it was computed. The reasons live in
    # ``score_breakdowns``; these two columns are only a cache so lists can sort on it.
    confidence: Mapped[int | None] = mapped_column(Integer, index=True)
    scored_at: Mapped[datetime | None] = mapped_column(UTCDateTime, index=True)

    sightings: Mapped[list[ObservableSighting]] = relationship(
        back_populates="observable", cascade="all, delete-orphan"
    )
    enrichments: Mapped[list[Enrichment]] = relationship(
        back_populates="observable", cascade="all, delete-orphan"
    )


class ObservableSighting(Base):
    """Evidence: where in which record an indicator was seen."""

    __tablename__ = "observable_sightings"
    __table_args__ = (UniqueConstraint("observable_id", "event_id", "field"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    observable_id: Mapped[int] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_id: Mapped[str] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True, nullable=False
    )
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    field: Mapped[str] = mapped_column(String(20), nullable=False)  # title | description | content
    start: Mapped[int] = mapped_column(Integer, nullable=False)
    end: Mapped[int] = mapped_column(Integer, nullable=False)
    snippet: Mapped[str] = mapped_column(String(400), nullable=False)
    was_defanged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)

    observable: Mapped[Observable] = relationship(back_populates="sightings")


class Enrichment(Base):
    """One provider's answer about one observable. Provider output is untrusted text."""

    __tablename__ = "enrichments"
    __table_args__ = (UniqueConstraint("observable_id", "provider"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    observable_id: Mapped[int] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)  # ok | not_found | error
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(String(500))
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)

    observable: Mapped[Observable] = relationship(back_populates="enrichments")


class Entity(Base):
    """A named malware family or threat actor found by dictionary match."""

    __tablename__ = "entities"
    __table_args__ = (UniqueConstraint("kind", "name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    aliases: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EntityMention(Base):
    __tablename__ = "entity_mentions"
    __table_args__ = (UniqueConstraint("entity_id", "event_id", "field"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    entity_id: Mapped[int] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_id: Mapped[str] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True, nullable=False
    )
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    field: Mapped[str] = mapped_column(String(20), nullable=False)
    start: Mapped[int] = mapped_column(Integer, nullable=False)
    end: Mapped[int] = mapped_column(Integer, nullable=False)
    snippet: Mapped[str] = mapped_column(String(400), nullable=False)


class ScoreBreakdown(Base):
    """Why an observable has the score it has. A new row is added when the score moves."""

    __tablename__ = "score_breakdowns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    observable_id: Mapped[int] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True, nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    formula_version: Mapped[str] = mapped_column(String(10), nullable=False)
    components: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    computed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EntityLink(Base):
    """An indicator linked to an entity (or a CVE) because 2+ independent sources agree."""

    __tablename__ = "entity_links"
    __table_args__ = (
        UniqueConstraint("observable_id", "entity_id", "target_observable_id"),
        Index("ix_entity_links_entity", "entity_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    observable_id: Mapped[int] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # Exactly one of these two is set.
    entity_id: Mapped[int | None] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    target_observable_id: Mapped[int | None] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True
    )
    target_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    relation: Mapped[str] = mapped_column(String(30), default="co-mentioned", nullable=False)
    source_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source_count: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(UTCDateTime)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class AttackMapping(Base):
    """A record that supports an ATT&CK technique, with the exact words that did."""

    __tablename__ = "attack_mappings"
    __table_args__ = (UniqueConstraint("event_id", "technique_id", "field"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True, nullable=False
    )
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True, nullable=False)
    technique_id: Mapped[str] = mapped_column(String(12), index=True, nullable=False)
    match_type: Mapped[str] = mapped_column(String(10), nullable=False)  # explicit | phrase
    field: Mapped[str] = mapped_column(String(20), nullable=False)
    start: Mapped[int] = mapped_column(Integer, nullable=False)
    end: Mapped[int] = mapped_column(Integer, nullable=False)
    snippet: Mapped[str] = mapped_column(String(400), nullable=False)
    matched_rule: Mapped[str] = mapped_column(String(120), nullable=False)


class AiAnalysis(Base):
    """One attempt to analyse a record with a model, successful or not. Also the audit log.

    The prompt itself is not stored, only its hash, so a result can be matched to its input
    without keeping a second copy of the text.
    """

    __tablename__ = "ai_analyses"
    __table_args__ = (Index("ix_ai_analyses_event_kind", "event_id", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("intelligence_records.event_id"), index=True, nullable=False
    )
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    # ok | invalid | error | disabled. Anything but ok carries a plain extractive fallback.
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    method: Mapped[str] = mapped_column(String(12), nullable=False)  # llm | extractive
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    model: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(10), nullable=False)
    input_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class Watchlist(Base):
    """Things I care about. A match above ``min_confidence`` raises an alert."""

    __tablename__ = "watchlists"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    min_confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Channel names to notify: slack, discord, telegram, email, splunk. Empty means record only.
    channels: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)

    entries: Mapped[list[WatchlistEntry]] = relationship(
        back_populates="watchlist", cascade="all, delete-orphan"
    )


class WatchlistEntry(Base):
    __tablename__ = "watchlist_entries"
    __table_args__ = (UniqueConstraint("watchlist_id", "match_type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    watchlist_id: Mapped[int] = mapped_column(
        ForeignKey("watchlists.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # value: exact indicator | domain: this domain and its subdomains | cidr: an IP range
    # entity: a malware family, actor or campaign name (needs a 2+ source link)
    match_type: Mapped[str] = mapped_column(String(10), nullable=False)
    value: Mapped[str] = mapped_column(String(300), nullable=False)

    watchlist: Mapped[Watchlist] = relationship(back_populates="entries")


class Alert(Base):
    """One alert per (watchlist, indicator). Seeing it again updates it, it does not repeat."""

    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("watchlist_id", "observable_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    watchlist_id: Mapped[int] = mapped_column(
        ForeignKey("watchlists.id", ondelete="CASCADE"), index=True, nullable=False
    )
    observable_id: Mapped[int] = mapped_column(
        ForeignKey("observables.id", ondelete="CASCADE"), index=True, nullable=False
    )
    matched_on: Mapped[str] = mapped_column(String(400), nullable=False)
    confidence: Mapped[int | None] = mapped_column(Integer)  # score when last notified
    match_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_matched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    last_matched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    last_notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    watchlist: Mapped[Watchlist] = relationship()
    observable: Mapped[Observable] = relationship()
    deliveries: Mapped[list[AlertDelivery]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class AlertDelivery(Base):
    __tablename__ = "alert_deliveries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    channel: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    # pending | sent | failed | throttled | gave_up
    status: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, index=True)

    alert: Mapped[Alert] = relationship(back_populates="deliveries")


class IntegrationRun(Base):
    """Outbound pushes (MISP, Splunk) and what happened, so I can see them later."""

    __tablename__ = "integration_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(12), nullable=False)  # ok | error
    item_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    detail: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    include_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
