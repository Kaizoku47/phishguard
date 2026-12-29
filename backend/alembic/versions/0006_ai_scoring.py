"""Add the AI scoring engine result and the combined risk columns.

Additive only: ``score`` and ``risk_band`` stay the deterministic result. The
new columns hold the bounded AI result (policy version 1 of the table in
``app/services/analysis/ai_score.py``), the combined assessment and the
override that fired.

Revision ID: 0006_ai_scoring
Revises: 0005_mailbox_folder
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_ai_scoring"
down_revision: str | Sequence[str] | None = "0005_mailbox_folder"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "analysis_results",
        sa.Column(
            "ai_status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'disabled'"),
        ),
    )
    op.add_column("analysis_results", sa.Column("ai_reason", sa.Text(), nullable=True))
    op.add_column(
        "analysis_results",
        sa.Column("ai_score", sa.SmallInteger(), nullable=True),
    )
    op.add_column(
        "analysis_results",
        sa.Column(
            "ai_findings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "analysis_results",
        sa.Column("combined_score", sa.SmallInteger(), nullable=True),
    )
    op.add_column(
        "analysis_results",
        sa.Column("combined_band", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "analysis_results",
        sa.Column("combined_override", sa.String(length=48), nullable=True),
    )
    op.add_column(
        "analysis_results",
        sa.Column("ai_policy_version", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "analysis_results",
        sa.Column("ai_engine_version", sa.String(length=32), nullable=True),
    )
    op.create_check_constraint(
        "ck_analysis_results_ai_score", "analysis_results", "ai_score BETWEEN 0 AND 100"
    )
    op.create_check_constraint(
        "ck_analysis_results_combined_score",
        "analysis_results",
        "combined_score BETWEEN 0 AND 100",
    )
    op.create_check_constraint(
        "ck_analysis_results_combined_band",
        "analysis_results",
        "combined_band IS NULL OR combined_band IN ('low','medium','high','critical')",
    )
    op.create_check_constraint(
        "ck_analysis_results_ai_status",
        "analysis_results",
        "ai_status IN ('disabled','available','unavailable','failed')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_analysis_results_ai_status", "analysis_results", type_="check")
    op.drop_constraint("ck_analysis_results_combined_band", "analysis_results", type_="check")
    op.drop_constraint("ck_analysis_results_combined_score", "analysis_results", type_="check")
    op.drop_constraint("ck_analysis_results_ai_score", "analysis_results", type_="check")
    op.drop_column("analysis_results", "ai_engine_version")
    op.drop_column("analysis_results", "ai_policy_version")
    op.drop_column("analysis_results", "combined_override")
    op.drop_column("analysis_results", "combined_band")
    op.drop_column("analysis_results", "combined_score")
    op.drop_column("analysis_results", "ai_findings")
    op.drop_column("analysis_results", "ai_score")
    op.drop_column("analysis_results", "ai_reason")
    op.drop_column("analysis_results", "ai_status")
