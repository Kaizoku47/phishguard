"""Record which IMAP folder each mailbox message came from.

The inbox filters on this column, so switching folder shows that folder's mail
instead of everything ever collected. Rows collected before this revision have
no folder; they stay NULL and appear only when no folder filter is applied.

Revision ID: 0005_mailbox_folder
Revises: 0004_analyst_verdict
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_mailbox_folder"
down_revision: str | Sequence[str] | None = "0004_analyst_verdict"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "email_evidence",
        sa.Column("mailbox_folder", sa.String(length=255), nullable=True),
    )
    # The inbox always filters source + folder, so index the pair.
    op.create_index(
        "ix_email_evidence_mailbox_folder",
        "email_evidence",
        ["source", "mailbox_folder"],
    )
    # Mail collected before this revision came from the only folder the poller
    # used: INBOX. Backfilling keeps those messages visible when the inbox
    # filters on INBOX, instead of leaving them orphaned.
    op.execute(
        "UPDATE email_evidence SET mailbox_folder = 'INBOX' "
        "WHERE source = 'mailbox' AND mailbox_folder IS NULL"
    )


def downgrade() -> None:
    op.drop_index("ix_email_evidence_mailbox_folder", table_name="email_evidence")
    op.drop_column("email_evidence", "mailbox_folder")
