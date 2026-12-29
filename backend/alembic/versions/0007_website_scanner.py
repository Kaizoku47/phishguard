"""Add the website phishing scanner tables.

Two new tables hold one submitted URL and its current result. ``audit_events``
gains a nullable ``website_scan_id`` link so a verdict or delete audit record
can name its scan and still survive a physical delete. No email table changes.

Revision ID: 0007_website_scanner
Revises: 0006_ai_scoring
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007_website_scanner"
down_revision: str | Sequence[str] | None = "0006_ai_scoring"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "website_scans",
        sa.Column(
            "id",
            sa.Uuid(),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "received_at",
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
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("host", sa.String(length=253), nullable=False),
        sa.Column("scheme", sa.String(length=8), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("failure_reason", sa.String(length=64), nullable=True),
        sa.Column("analyst_verdict", sa.String(length=16), nullable=True),
        sa.Column("analyst_verdict_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_website_scans"),
        sa.CheckConstraint(
            "status IN ('scanning','complete','failed','deleted')",
            name="ck_website_scans_status",
        ),
        sa.CheckConstraint(
            "(status = 'deleted' AND deleted_at IS NOT NULL) "
            "OR (status <> 'deleted' AND deleted_at IS NULL)",
            name="ck_website_scans_deleted_state",
        ),
        sa.CheckConstraint(
            "analyst_verdict IS NULL OR analyst_verdict IN ('malicious','safe','needs_review')",
            name="ck_website_scans_analyst_verdict",
        ),
        sa.CheckConstraint(
            "(analyst_verdict IS NULL AND analyst_verdict_at IS NULL) "
            "OR (analyst_verdict IS NOT NULL AND analyst_verdict_at IS NOT NULL)",
            name="ck_website_scans_analyst_verdict_state",
        ),
    )
    op.create_index("ix_website_scans_received_at", "website_scans", ["received_at"])
    op.create_index("ix_website_scans_status", "website_scans", ["status"])
    op.create_index("ix_website_scans_deleted_at", "website_scans", ["deleted_at"])

    op.create_table(
        "website_analysis_results",
        sa.Column(
            "id",
            sa.Uuid(),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("website_scan_id", sa.Uuid(), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("risk_band", sa.String(length=16), nullable=False),
        sa.Column("signals", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "intelligence_results",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "ai_status",
            sa.String(length=24),
            server_default=sa.text("'disabled'"),
            nullable=False,
        ),
        sa.Column("ai_reason", sa.String(length=64), nullable=True),
        sa.Column("ai_score", sa.SmallInteger(), nullable=True),
        sa.Column(
            "ai_findings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("combined_score", sa.SmallInteger(), nullable=True),
        sa.Column("combined_band", sa.String(length=16), nullable=True),
        sa.Column("combined_override", sa.String(length=48), nullable=True),
        sa.Column("ai_policy_version", sa.String(length=32), nullable=True),
        sa.Column("ai_engine_version", sa.String(length=32), nullable=True),
        sa.Column("engine_version", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_website_analysis_results"),
        sa.ForeignKeyConstraint(
            ["website_scan_id"],
            ["website_scans.id"],
            name="fk_website_analysis_results_website_scan_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("website_scan_id", name="uq_website_analysis_results_website_scan_id"),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name="ck_website_analysis_results_score"),
        sa.CheckConstraint(
            "risk_band IN ('low','medium','high','critical')",
            name="ck_website_analysis_results_band",
        ),
        sa.CheckConstraint(
            "ai_score BETWEEN 0 AND 100", name="ck_website_analysis_results_ai_score"
        ),
        sa.CheckConstraint(
            "combined_score BETWEEN 0 AND 100",
            name="ck_website_analysis_results_combined_score",
        ),
        sa.CheckConstraint(
            "combined_band IS NULL OR combined_band IN ('low','medium','high','critical')",
            name="ck_website_analysis_results_combined_band",
        ),
        sa.CheckConstraint(
            "ai_status IN ('disabled','available','unavailable','failed')",
            name="ck_website_analysis_results_ai_status",
        ),
    )
    op.create_index(
        "ix_website_analysis_results_website_scan_id",
        "website_analysis_results",
        ["website_scan_id"],
    )

    op.add_column("audit_events", sa.Column("website_scan_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_audit_events_website_scan_id",
        "audit_events",
        "website_scans",
        ["website_scan_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_audit_events_website_scan_id", "audit_events", ["website_scan_id"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_website_scan_id", table_name="audit_events")
    op.drop_constraint("fk_audit_events_website_scan_id", "audit_events", type_="foreignkey")
    op.drop_column("audit_events", "website_scan_id")
    op.drop_index(
        "ix_website_analysis_results_website_scan_id",
        table_name="website_analysis_results",
    )
    op.drop_table("website_analysis_results")
    op.drop_index("ix_website_scans_deleted_at", table_name="website_scans")
    op.drop_index("ix_website_scans_status", table_name="website_scans")
    op.drop_index("ix_website_scans_received_at", table_name="website_scans")
    op.drop_table("website_scans")
