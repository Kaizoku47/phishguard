"""Add supplementary AI narrative columns to website scan results.

Mirrors the email analysis narrative columns: prose is optional, stored only
when the status is 'available', and never changes the score.

Revision ID: 0009_website_ai_narrative
Revises: 0008_website_page_evidence
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_website_ai_narrative"
down_revision: str | Sequence[str] | None = "0008_website_page_evidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("website_analysis_results", sa.Column("narrative", sa.Text(), nullable=True))
    op.add_column(
        "website_analysis_results",
        sa.Column(
            "narrative_status",
            sa.String(length=24),
            server_default=sa.text("'disabled'"),
            nullable=False,
        ),
    )
    op.add_column(
        "website_analysis_results", sa.Column("narrative_reason", sa.Text(), nullable=True)
    )
    op.create_check_constraint(
        "ck_website_analysis_results_narrative_state",
        "website_analysis_results",
        "(narrative_status = 'available' AND narrative IS NOT NULL) "
        "OR (narrative_status <> 'available' AND narrative IS NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_website_analysis_results_narrative_state",
        "website_analysis_results",
        type_="check",
    )
    op.drop_column("website_analysis_results", "narrative_reason")
    op.drop_column("website_analysis_results", "narrative_status")
    op.drop_column("website_analysis_results", "narrative")
