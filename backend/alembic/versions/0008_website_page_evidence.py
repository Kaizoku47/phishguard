"""Add bounded page evidence to website scan results.

Nullable JSONB. Only the bounded evidence extracted from an HTML page is
stored (title, text excerpt and form facts). Raw page bytes are never stored,
and a scan without a page keeps NULL.

Revision ID: 0008_website_page_evidence
Revises: 0007_website_scanner
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008_website_page_evidence"
down_revision: str | Sequence[str] | None = "0007_website_scanner"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "website_analysis_results",
        sa.Column("page_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("website_analysis_results", "page_evidence")
