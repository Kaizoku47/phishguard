"""The ``website_scans`` table: one submitted URL and its state.

A scan row is created before the investigation runs. The URL is stored in
normalized form only: no credentials, no fragment, lowercase host. The human
analyst verdict lives here, not on the result row, so a re-scan cannot erase
it, and neither scoring engine may read it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.website_analysis_result import WebsiteAnalysisResult

STATUS_SCANNING = "scanning"
STATUS_COMPLETE = "complete"
STATUS_FAILED = "failed"
STATUS_DELETED = "deleted"

WEBSITE_SCAN_STATUSES: tuple[str, ...] = (
    STATUS_SCANNING,
    STATUS_COMPLETE,
    STATUS_FAILED,
    STATUS_DELETED,
)


class WebsiteScan(Base):
    """One submitted URL: its normalized address, state and human label."""

    __tablename__ = "website_scans"

    __table_args__ = (
        CheckConstraint(
            "status IN ('scanning','complete','failed','deleted')",
            name="status",
        ),
        CheckConstraint(
            "(status = 'deleted' AND deleted_at IS NOT NULL) "
            "OR (status <> 'deleted' AND deleted_at IS NULL)",
            name="deleted_state",
        ),
        CheckConstraint(
            "analyst_verdict IS NULL OR analyst_verdict IN ('malicious','safe','needs_review')",
            name="analyst_verdict",
        ),
        CheckConstraint(
            "(analyst_verdict IS NULL AND analyst_verdict_at IS NULL) "
            "OR (analyst_verdict IS NOT NULL AND analyst_verdict_at IS NOT NULL)",
            name="analyst_verdict_state",
        ),
        Index("ix_website_scans_received_at", "received_at"),
        Index("ix_website_scans_status", "status"),
        Index("ix_website_scans_deleted_at", "deleted_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    received_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    # Normalized URL. Credentials and fragment are removed before storage.
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    host: Mapped[str] = mapped_column(String(253), nullable=False)
    scheme: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    # Machine-readable only, never page text or a traceback.
    failure_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Human decision: 'malicious', 'safe' or 'needs_review'. Never a score input.
    analyst_verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    analyst_verdict_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    analysis_result: Mapped[WebsiteAnalysisResult | None] = relationship(
        back_populates="website_scan",
        uselist=False,
        passive_deletes=True,
    )


__all__ = ["WEBSITE_SCAN_STATUSES", "WebsiteScan"]
