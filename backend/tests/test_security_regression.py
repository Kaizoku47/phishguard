"""Milestone 2.3.7 security-boundary regression checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from app.api.v1.analysis import ReportResponse
from app.main import create_app
from app.models import Base
from app.services.analysis import agent as agent_module
from app.services.analysis.agent import TOOL_NAMES


class _RedirectResponse:
    status = 302

    def getheader(self, name: str) -> str | None:
        return None

    def read1(self, size: int) -> bytes:
        return b""


class _RedirectConnection:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.closed = False

    def request(self, *args: Any, **kwargs: Any) -> None:
        return None

    def getresponse(self) -> _RedirectResponse:
        return _RedirectResponse()

    def close(self) -> None:
        self.closed = True


def test_no_raw_body_or_attachment_download_endpoint() -> None:
    paths = create_app().openapi()["paths"]
    for path in paths:
        lowered = path.lower()
        assert "/body" not in lowered
        assert "download" not in lowered
    assert "/api/v1/emails/{email_id}/report" in paths


def test_report_schema_exposes_no_storage_details() -> None:
    fields = set(ReportResponse.model_fields)
    assert fields.isdisjoint({"body", "raw_body", "storage_id", "path", "evidence_root"})


def test_exactly_eight_domain_tables_in_metadata() -> None:
    """The table set is a deliberate, reviewed list.

    ``mailbox_cursor`` was added by the mailbox-ingestion change (migration 0003);
    it holds no message content, only how far one folder has been read.
    ``website_scans`` and ``website_analysis_results`` were added by the website
    scanner (migration 0007); they hold one submitted URL and its result only.
    """
    assert set(Base.metadata.tables) == {
        "email_evidence",
        "parsed_emails",
        "email_attachments",
        "audit_events",
        "analysis_results",
        "mailbox_cursor",
        "website_scans",
        "website_analysis_results",
    }


def test_no_new_migration_was_added() -> None:
    versions = Path(__file__).parents[1] / "alembic" / "versions"
    names = sorted(path.name for path in versions.glob("*.py") if not path.name.startswith("__"))
    # 0004 adds two nullable human-verdict columns to email_evidence only.
    # 0005 adds one nullable column, the IMAP folder a mailbox message came
    # from, so the inbox can list one folder at a time. No new table in
    # either, and no change to the automated result.
    # 0006 adds the AI scoring result and combined-risk columns to
    # analysis_results only. No new table, and score/risk_band stay deterministic.
    # 0007 adds the two website scanner tables and a nullable audit link. No
    # email table changes. 0008 adds one nullable page_evidence column to
    # website_analysis_results only. 0009 adds supplementary narrative columns
    # and a state check to website_analysis_results only.
    assert names == [
        "0001_baseline.py",
        "0002_email_ingestion.py",
        "0003_mailbox_ingestion.py",
        "0004_analyst_verdict.py",
        "0005_mailbox_folder.py",
        "0006_ai_scoring.py",
        "0007_website_scanner.py",
        "0008_website_page_evidence.py",
        "0009_website_ai_narrative.py",
    ]


def test_seven_tool_allowlist_is_unchanged() -> None:
    assert (
        frozenset(
            {
                "get_headers",
                "get_signals",
                "get_links",
                "get_attachments",
                "lookup_domain",
                "lookup_hash",
                "record_finding",
            }
        )
        == TOOL_NAMES
    )


def test_redirect_response_is_not_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.analysis.agent import AgentProviderError, _post_chat_completion

    from tests.test_agent import make_settings

    monkeypatch.setattr(agent_module, "_PinnedHTTPSConnection", _RedirectConnection)
    monkeypatch.setattr(
        agent_module, "_resolve_and_validate", lambda host, deadline=None: ("93.184.216.34",)
    )
    with pytest.raises(AgentProviderError, match="provider error"):
        _post_chat_completion(make_settings(), [])
