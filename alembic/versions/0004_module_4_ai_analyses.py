"""module 4 ai analyses

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-21 17:57:52.256865

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0004"
down_revision: Union[str, Sequence[str], None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # A database built by create_all from the Module 4 models already has all of this.
    if sa.inspect(op.get_bind()).has_table("ai_analyses"):
        return
    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("method", sa.String(length=12), nullable=False),
        sa.Column("provider", sa.String(length=20), nullable=False),
        sa.Column("model", sa.String(length=120), nullable=False),
        sa.Column("prompt_version", sa.String(length=10), nullable=False),
        sa.Column("input_hash", sa.String(length=64), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error", sa.String(length=300), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["intelligence_records.event_id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("ai_analyses", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_ai_analyses_created_at"), ["created_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_ai_analyses_event_id"), ["event_id"], unique=False)
        batch_op.create_index("ix_ai_analyses_event_kind", ["event_id", "kind"], unique=False)
        batch_op.create_index(batch_op.f("ix_ai_analyses_input_hash"), ["input_hash"], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("ai_analyses", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_ai_analyses_input_hash"))
        batch_op.drop_index("ix_ai_analyses_event_kind")
        batch_op.drop_index(batch_op.f("ix_ai_analyses_event_id"))
        batch_op.drop_index(batch_op.f("ix_ai_analyses_created_at"))

    op.drop_table("ai_analyses")
