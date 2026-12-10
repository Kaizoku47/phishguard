"""The ``mailbox_cursor`` table: how far one mailbox folder has been read.

One row per configured folder. ``uidvalidity`` is the IMAP UIDVALIDITY value the
cursor was recorded under; when the server reports a different value the UIDs
from the old session are meaningless, so the cursor is reset and the folder is
re-scanned. Digest duplicate detection makes that re-scan safe: an already
ingested message is skipped, not stored twice.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class MailboxCursor(Base):
    """Cursor for one mailbox folder."""

    __tablename__ = "mailbox_cursor"

    __table_args__ = (
        UniqueConstraint("folder", name="uq_mailbox_cursor_folder"),
        Index("ix_mailbox_cursor_folder", "folder"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    folder: Mapped[str] = mapped_column(String(255), nullable=False)
    # IMAP UIDVALIDITY. A change invalidates every previously seen UID.
    uidvalidity: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_uid: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # Counters for the operator, not a security control.
    ingested_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


__all__ = ["MailboxCursor"]
