"""module 3 scoring correlation attack

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-21 17:50:21.818903

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0003"
down_revision: Union[str, Sequence[str], None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # A database built by create_all from the Module 3 models already has all of this.
    if sa.inspect(op.get_bind()).has_table("score_breakdowns"):
        return
    op.create_table(
        "entity_links",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("observable_id", sa.Integer(), nullable=False),
        sa.Column("entity_id", sa.Integer(), nullable=True),
        sa.Column("target_observable_id", sa.Integer(), nullable=True),
        sa.Column("target_kind", sa.String(length=20), nullable=False),
        sa.Column("relation", sa.String(length=30), nullable=False),
        sa.Column("source_ids", sa.JSON(), nullable=False),
        sa.Column("source_count", sa.Integer(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_demo", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["entity_id"], ["entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["observable_id"], ["observables.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_observable_id"], ["observables.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("observable_id", "entity_id", "target_observable_id"),
    )
    with op.batch_alter_table("entity_links", schema=None) as batch_op:
        batch_op.create_index("ix_entity_links_entity", ["entity_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_entity_links_observable_id"), ["observable_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_entity_links_target_observable_id"),
            ["target_observable_id"],
            unique=False,
        )

    op.create_table(
        "score_breakdowns",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("observable_id", sa.Integer(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("formula_version", sa.String(length=10), nullable=False),
        sa.Column("components", sa.JSON(), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["observable_id"], ["observables.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("score_breakdowns", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_score_breakdowns_observable_id"), ["observable_id"], unique=False
        )

    op.create_table(
        "attack_mappings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("technique_id", sa.String(length=12), nullable=False),
        sa.Column("match_type", sa.String(length=10), nullable=False),
        sa.Column("field", sa.String(length=20), nullable=False),
        sa.Column("start", sa.Integer(), nullable=False),
        sa.Column("end", sa.Integer(), nullable=False),
        sa.Column("snippet", sa.String(length=400), nullable=False),
        sa.Column("matched_rule", sa.String(length=120), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["intelligence_records.event_id"],
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id", "technique_id", "field"),
    )
    with op.batch_alter_table("attack_mappings", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_attack_mappings_event_id"), ["event_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_attack_mappings_source_id"), ["source_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_attack_mappings_technique_id"), ["technique_id"], unique=False
        )

    with op.batch_alter_table("intelligence_records", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("attack_revision", sa.Integer(), server_default="0", nullable=False)
        )
        batch_op.create_index(
            batch_op.f("ix_intelligence_records_attack_revision"), ["attack_revision"], unique=False
        )

    with op.batch_alter_table("observables", schema=None) as batch_op:
        batch_op.add_column(sa.Column("confidence", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("scored_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(batch_op.f("ix_observables_confidence"), ["confidence"], unique=False)
        batch_op.create_index(batch_op.f("ix_observables_scored_at"), ["scored_at"], unique=False)

    with op.batch_alter_table("sources", schema=None) as batch_op:
        batch_op.add_column(sa.Column("admiralty_grade", sa.String(length=1), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("sources", schema=None) as batch_op:
        batch_op.drop_column("admiralty_grade")

    with op.batch_alter_table("observables", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_observables_scored_at"))
        batch_op.drop_index(batch_op.f("ix_observables_confidence"))
        batch_op.drop_column("scored_at")
        batch_op.drop_column("confidence")

    with op.batch_alter_table("intelligence_records", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_intelligence_records_attack_revision"))
        batch_op.drop_column("attack_revision")

    with op.batch_alter_table("attack_mappings", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_attack_mappings_technique_id"))
        batch_op.drop_index(batch_op.f("ix_attack_mappings_source_id"))
        batch_op.drop_index(batch_op.f("ix_attack_mappings_event_id"))

    op.drop_table("attack_mappings")
    with op.batch_alter_table("score_breakdowns", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_score_breakdowns_observable_id"))

    op.drop_table("score_breakdowns")
    with op.batch_alter_table("entity_links", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_entity_links_target_observable_id"))
        batch_op.drop_index(batch_op.f("ix_entity_links_observable_id"))
        batch_op.drop_index("ix_entity_links_entity")

    op.drop_table("entity_links")
