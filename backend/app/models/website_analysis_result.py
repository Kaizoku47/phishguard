"""The ``website_analysis_results`` table: one current result per scan.

Mirrors the email analysis shape so both scanners share the combined-score
policy: ``score`` and ``risk_band`` stay deterministic, the AI engine adds
bounded points up to its cap, and ``combined_*`` holds the unified result.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.models.website_scan import WebsiteScan


class WebsiteAnalysisResult(Base):
    """The deterministic result for one website scan, plus AI and combined fields."""

    __tablename__ = "website_analysis_results"

    __table_args__ = (
        UniqueConstraint("website_scan_id", name="uq_website_analysis_results_website_scan_id"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score"),
        CheckConstraint(
            "risk_band IN ('low','medium','high','critical')",
            name="band",
        ),
        CheckConstraint("ai_score BETWEEN 0 AND 100", name="ai_score"),
        CheckConstraint("combined_score BETWEEN 0 AND 100", name="combined_score"),
        CheckConstraint(
            "combined_band IS NULL OR combined_band IN ('low','medium','high','critical')",
            name="combined_band",
        ),
        CheckConstraint(
            "ai_status IN ('disabled','available','unavailable','failed')",
            name="ai_status",
        ),
        CheckConstraint(
            "(narrative_status = 'available' AND narrative IS NOT NULL) "
            "OR (narrative_status <> 'available' AND narrative IS NULL)",
            name="narrative_state",
        ),
        Index("ix_website_analysis_results_website_scan_id", "website_scan_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, server_default=text("gen_random_uuid()")
    )
    website_scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("website_scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    risk_band: Mapped[str] = mapped_column(String(16), nullable=False)
    signals: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    intelligence_results: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    # Bounded facts from the fetched HTML page only. Raw page bytes are never
    # stored. NULL when page fetch is off or the scan predates the fetcher.
    page_evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    ai_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'disabled'")
    )
    ai_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ai_score: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    ai_findings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    combined_score: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    combined_band: Mapped[str | None] = mapped_column(String(16), nullable=True)
    combined_override: Mapped[str | None] = mapped_column(String(48), nullable=True)
    # Supplementary AI prose. It explains; it does not decide.
    narrative: Mapped[str | None] = mapped_column(Text, nullable=True)
    narrative_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'disabled'")
    )
    narrative_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_policy_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ai_engine_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    website_scan: Mapped[WebsiteScan] = relationship(back_populates="analysis_result")


__all__ = ["WebsiteAnalysisResult"]
