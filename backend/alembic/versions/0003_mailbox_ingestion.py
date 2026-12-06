"""Add mailbox ingestion: evidence source and the mailbox cursor.

Adds:

* ``email_evidence.source``        - 'upload' or 'mailbox'. Only a message pulled
  from the configured mailbox may ever carry verified authentication evidence.
* ``mailbox_cursor``               - one row per mailbox folder: UIDVALIDITY and
  the last UID that was handled successfully.

UIDVALIDITY changes are handled by resetting ``last_uid`` to 0 and re-scanning
the folder. Re-scanning is safe because ingestion skips a message whose SHA-256
digest is already stored, so a reset can never duplicate evidence.

Revision ID: 0003_mailbox_ingestion
Revises: 0002_email_ingestion
Create Date: 2026-12-04
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003_mailbox_ingestion"
down_revision: str | Sequence[str] | None = "0002_email_ingestion"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the source column and the cursor table."""
    op.add_column(
        "email_evidence",
        sa.Column(
            "source",
            sa.String(length=16),
            server_default=sa.text("'upload'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_email_evidence_source"),
        "email_evidence",
        "source IN ('upload','mailbox')",
    )
    op.create_index(
        "ix_email_evidence_source",
        "email_evidence",
        ["source"],
        unique=False,
    )

    op.create_table(
        "mailbox_cursor",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("folder", sa.String(length=255), nullable=False),
        sa.Column("uidvalidity", sa.BigInteger(), nullable=False),
        sa.Column("last_uid", sa.BigInteger(), nullable=False),
        sa.Column("ingested_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mailbox_cursor")),
        sa.UniqueConstraint("folder", name="uq_mailbox_cursor_folder"),
    )
    op.create_index("ix_mailbox_cursor_folder", "mailbox_cursor", ["folder"], unique=False)


def downgrade() -> None:
    """Remove the cursor table and the source column."""
    op.drop_index("ix_mailbox_cursor_folder", table_name="mailbox_cursor")
    op.drop_table("mailbox_cursor")
    op.drop_index("ix_email_evidence_source", table_name="email_evidence")
    op.drop_constraint(op.f("ck_email_evidence_source"), "email_evidence", type_="check")
    op.drop_column("email_evidence", "source")
