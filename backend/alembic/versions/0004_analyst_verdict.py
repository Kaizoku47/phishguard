"""Add the human analyst verdict to email_evidence.

Adds two nullable columns to ``email_evidence``:

* ``analyst_verdict``     - 'malicious', 'safe' or 'needs_review', set by a
  person through ``PUT /api/v1/emails/{id}/verdict``. NULL means no human
  decision has been recorded.
* ``analyst_verdict_at``  - when the current verdict was recorded.

The columns live on the evidence row, not on ``analysis_results``, so a
re-analysis cannot erase a human decision. Nothing in the scoring engine reads
either column: the deterministic score cannot change through human input.

Revision ID: 0004_analyst_verdict
Revises: 0003_mailbox_ingestion
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_analyst_verdict"
down_revision: str | Sequence[str] | None = "0003_mailbox_ingestion"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the analyst verdict columns and their state constraints."""
    op.add_column(
        "email_evidence",
        sa.Column("analyst_verdict", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "email_evidence",
        sa.Column("analyst_verdict_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_email_evidence_analyst_verdict"),
        "email_evidence",
        "analyst_verdict IS NULL OR analyst_verdict IN ('malicious','safe','needs_review')",
    )
    op.create_check_constraint(
        op.f("ck_email_evidence_analyst_verdict_state"),
        "email_evidence",
        "(analyst_verdict IS NULL AND analyst_verdict_at IS NULL) "
        "OR (analyst_verdict IS NOT NULL AND analyst_verdict_at IS NOT NULL)",
    )


def downgrade() -> None:
    """Remove the analyst verdict columns and their constraints."""
    op.drop_constraint(
        op.f("ck_email_evidence_analyst_verdict_state"), "email_evidence", type_="check"
    )
    op.drop_constraint(op.f("ck_email_evidence_analyst_verdict"), "email_evidence", type_="check")
    op.drop_column("email_evidence", "analyst_verdict_at")
    op.drop_column("email_evidence", "analyst_verdict")
