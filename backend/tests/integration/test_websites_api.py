"""Integration tests for the website scanner API and PDF export (Phase 5)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from app.models import AuditEvent, WebsiteAnalysisResult, WebsiteScan
from app.services.analysis import website_service
from app.services.analysis.ai_score import AI_STATUS_AVAILABLE, AI_STATUS_FAILED
from app.services.analysis.website_ai_engine import (
    WebsiteAiScoringOutcome,
    WebsiteNarrativeOutcome,
)
from app.services.analysis.website_fetch import PageEvidence
from app.services.analysis.website_intel import WebsiteIntelligenceResult
from app.services.analysis.website_resources import ResourceAnalysis
from app.services.analysis.website_static import CssFacts, ScriptFacts
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.integration

URL = "https://paypa1.com/account/login"
TEST_KEY = "test-provider-key-for-website"


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base = get_settings()
    values: dict[str, object] = {
        "environment": "test",
        "evidence_root": tmp_path / "evidence",
        "database_url": base.database_url_test,
        "postgres_db": base.postgres_test_db,
        "agent_enabled": False,
        "agent_api_key": None,
        "ai_scoring_enabled": False,
        "otx_enabled": False,
        "otx_api_key": None,
        "vt_enabled": False,
        "vt_url_enabled": False,
        "rdap_enabled": False,
        "dns_checks_enabled": False,
        "geo_enabled": False,
        "website_fetch_enabled": True,
    }
    values.update(overrides)
    return base.model_copy(update=values)


def _page(**overrides: Any) -> PageEvidence:
    values: dict[str, Any] = {
        "fetched": True,
        "final_url": URL,
        "status_code": 200,
        "content_type": "text/html",
        "title": "Welcome",
        "text_excerpt": "Sign in to your account",
        "form_count": 0,
        "form_actions": (),
        "has_password_field": False,
        "meta_refresh": False,
        "script_count": 1,
        "redirect_count": 1,
        "hidden_field_count": 2,
        "has_password_get_form": False,
        "external_script_count": 1,
        "iframe_count": 1,
        "tls_issuer": "Test CA",
        "tls_cert_age_days": 120,
        "tls_hostname_mismatch": False,
        "error": None,
    }
    values.update(overrides)
    return PageEvidence(**values)


def _patch_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    *,
    ai: WebsiteAiScoringOutcome | None = None,
    page: PageEvidence | None = None,
) -> None:
    monkeypatch.setattr(website_service, "check_preflight", lambda settings: None)
    monkeypatch.setattr(
        website_service,
        "collect_website_intelligence",
        lambda target, settings: WebsiteIntelligenceResult(
            urls={target.url: {"pulse_count": 0}},
            missing=[{"target": "otx:domains:paypa1.com", "reason": "provider_timeout"}],
        ),
    )
    monkeypatch.setattr(
        website_service, "fetch_website_page", lambda target, settings: page or _page()
    )
    monkeypatch.setattr(
        website_service,
        "analyze_external_resources",
        lambda *args: ResourceAnalysis(script_facts=ScriptFacts(), css_facts=CssFacts()),
    )
    monkeypatch.setattr(
        website_service,
        "run_website_ai_scoring",
        lambda context, settings: (
            ai
            or WebsiteAiScoringOutcome(
                AI_STATUS_AVAILABLE,
                None,
                (("wai_credential_harvesting", "The page asks for a password."),),
            )
        ),
    )


async def _reset(url: str) -> None:
    from app.db.target import validate_test_target

    validate_test_target(url)
    engine = create_async_engine(url, pool_pre_ping=True)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "TRUNCATE website_analysis_results, website_scans, email_attachments, "
                    "parsed_emails, analysis_results, audit_events, mailbox_cursor, "
                    "email_evidence CASCADE"
                )
            )
    finally:
        await engine.dispose()


async def _read(settings: Settings, statement: Any) -> Any:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    engine = create_async_engine(settings.database_url_test, pool_pre_ping=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as session:
            return await session.scalar(statement)
    finally:
        await engine.dispose()


def _client(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def noop(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", noop)
    return TestClient(create_app(settings))


def test_full_scan_report_verdict_delete_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch)
    with _client(settings, monkeypatch) as client:
        created = client.post("/api/v1/websites", json={"url": URL})
        assert created.status_code == 201, created.text
        body = created.json()
        scan_id = body["id"]
        UUID(scan_id)
        assert body["status"] == "complete"
        assert body["url"] == URL
        # lookalike_domain 18 + url_credential_path 15 = 33.
        assert body["score"] == 33
        assert body["risk_band"] == "medium"

        listing = client.get("/api/v1/websites")
        assert listing.status_code == 200
        assert listing.json()["total"] == 1
        item = listing.json()["items"][0]
        assert item["id"] == scan_id
        assert item["score"] == 33
        assert item["combined_score"] == 33
        assert item["analyst_verdict"] is None

        status = client.get(f"/api/v1/websites/{scan_id}")
        assert status.status_code == 200
        assert status.json()["status"] == "complete"

        report = client.get(f"/api/v1/websites/{scan_id}/report")
        assert report.status_code == 200
        payload = report.json()
        assert payload["website_id"] == scan_id
        assert payload["url"] == URL
        assert payload["score"] == 33
        assert payload["ai_status"] == "disabled"
        assert payload["combined_score"] == 33
        assert payload["coverage"] == "deterministic_only"
        assert payload["page_evidence"]["fetched"] is True
        assert payload["page_evidence"]["title"] == "Welcome"
        assert payload["page_evidence"]["redirect_count"] == 1
        assert payload["page_evidence"]["hidden_field_count"] == 2
        assert payload["page_evidence"]["external_script_count"] == 1
        assert payload["page_evidence"]["iframe_count"] == 1
        assert payload["page_evidence"]["tls_issuer"] == "Test CA"
        assert payload["page_evidence"]["tls_cert_age_days"] == 120
        assert payload["page_evidence"]["tls_hostname_mismatch"] is False
        assert payload["page_evidence"]["js_credential_collection"] is False
        assert payload["page_evidence"]["resource_relationships"] == []
        assert payload["page_evidence"]["extracted_urls"] == []
        assert "visual_analysis" in payload["page_evidence"]
        assert payload["narrative"] is None
        assert payload["narrative_status"] == "disabled"
        assert payload["narrative_reason"] == "no AI agent configured"
        assert payload["intelligence"]["urls"][URL]["pulse_count"] == 0
        assert payload["intelligence"]["missing"][0]["reason"] == "provider_timeout"
        signal_ids = {signal["id"] for signal in payload["signals"]}
        assert {"lookalike_domain", "url_credential_path"} <= signal_ids

        pdf = client.get(f"/api/v1/websites/{scan_id}/report.pdf")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content.startswith(b"%PDF-")
        assert "no-store" in pdf.headers["cache-control"]

        verdict = client.put(f"/api/v1/websites/{scan_id}/verdict", json={"verdict": "malicious"})
        assert verdict.status_code == 200
        assert verdict.json()["analyst_verdict"] == "malicious"
        assert verdict.json()["analyst_verdict_at"] is not None
        report = client.get(f"/api/v1/websites/{scan_id}/report").json()
        assert report["analyst_verdict"] == "malicious"
        assert report["score"] == 33

        # Invalid verdict value is refused without echoing input.
        bad = client.put(f"/api/v1/websites/{scan_id}/verdict", json={"verdict": "phishing"})
        assert bad.status_code == 422
        assert bad.json() == {"detail": "Request could not be processed."}

        deleted = client.delete(f"/api/v1/websites/{scan_id}")
        assert deleted.status_code == 200
        assert deleted.json() == {"id": scan_id, "status": "deleted"}
        assert client.get(f"/api/v1/websites/{scan_id}/report").status_code == 404
        assert client.get(f"/api/v1/websites/{scan_id}").status_code == 404
        assert client.get(f"/api/v1/websites/{scan_id}/report.pdf").status_code == 404
        assert client.delete(f"/api/v1/websites/{scan_id}").status_code == 404
        listing = client.get("/api/v1/websites").json()
        assert listing["total"] == 0

    verdict_events = asyncio.run(
        _read(
            settings,
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.event_type == "analyst_verdict_set"),
        )
    )
    delete_events = asyncio.run(
        _read(
            settings,
            select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type == "deleted"),
        )
    )
    assert verdict_events == 1
    assert delete_events == 1


def test_report_returns_static_analysis_page_facts_and_exports_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    page = _page(
        hidden_auth_form=True,
        password_field_count=1,
        js_obfuscation_count=3,
        js_credential_collection=True,
        hidden_element_count=2,
        external_iframe_count=1,
        extracted_urls=("https://bit.ly/abc",),
        external_resource_domains=("other.test", "third.test"),
        images=(
            {
                "url": "https://cdn.other.test/a.png",
                "domain": "other.test",
                "mime_type": "image/png",
                "extension": "png",
                "width": 100,
                "height": 50,
                "embedded": False,
                "source": "img",
            },
        ),
        resource_relationships=({"kind": "iframe", "domain": "other.test", "external": True},),
        script_sources=("https://cdn.evil.test/app.js",),
        stylesheet_sources=("https://cdn.evil.test/style.css",),
        script_form_destinations=("https://collector.evil.test/post",),
        script_submit_urls=("https://secure-login.example.com/api/login",),
    )
    _patch_pipeline(monkeypatch, page=page)
    with _client(settings, monkeypatch) as client:
        created = client.post("/api/v1/websites", json={"url": URL})
        assert created.status_code == 201, created.text
        scan_id = created.json()["id"]
        report = client.get(f"/api/v1/websites/{scan_id}/report")
        assert report.status_code == 200
        payload = report.json()["page_evidence"]
        assert payload["hidden_auth_form"] is True
        assert payload["js_obfuscation_count"] == 3
        assert payload["js_credential_collection"] is True
        assert payload["extracted_urls"] == ["https://bit.ly/abc"]
        assert payload["external_resource_domains"] == ["other.test", "third.test"]
        assert payload["images"][0]["mime_type"] == "image/png"
        assert payload["resource_relationships"][0]["kind"] == "iframe"
        # The resource fields must round-trip: the strict schema silently drops
        # an undeclared field and would hide the whole page-evidence entry.
        assert payload["script_sources"] == ["https://cdn.evil.test/app.js"]
        assert payload["stylesheet_sources"] == ["https://cdn.evil.test/style.css"]
        assert payload["script_form_destinations"] == ["https://collector.evil.test/post"]
        assert payload["script_submit_urls"] == ["https://secure-login.example.com/api/login"]
        assert payload["resource_analysis"]["status"] == "no_resources"
        signal_ids = {signal["id"] for signal in report.json()["signals"]}
        assert {
            "page_hidden_login_form",
            "page_script_obfuscation",
            "page_script_credential_collection",
            "page_embedded_suspicious_url",
            "page_external_iframe",
        } <= signal_ids
        pdf = client.get(f"/api/v1/websites/{scan_id}/report.pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")


def test_invalid_url_is_refused_with_a_plain_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch)
    with _client(settings, monkeypatch) as client:
        ftp = client.post("/api/v1/websites", json={"url": "ftp://example.com/file"})
        assert ftp.status_code == 422
        assert ftp.json() == {"detail": "Only http and https URLs are accepted."}
        empty = client.post("/api/v1/websites", json={"url": "   "})
        assert empty.status_code == 422
        assert empty.json() == {"detail": "Add a URL to scan."}
        extra = client.post("/api/v1/websites", json={"url": URL, "extra": 1})
        assert extra.status_code == 422
        assert extra.json() == {"detail": "Request could not be processed."}
    count = asyncio.run(_read(settings, select(func.count()).select_from(WebsiteScan)))
    assert count == 0


def test_compulsory_ai_failure_returns_503_and_stores_no_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=SecretStr(TEST_KEY))
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch, ai=WebsiteAiScoringOutcome(AI_STATUS_FAILED, "ai_schema_invalid"))
    with _client(settings, monkeypatch) as client:
        failed = client.post("/api/v1/websites", json={"url": URL})
        assert failed.status_code == 503
        assert failed.json() == {"detail": "Investigation failed."}
        listing = client.get("/api/v1/websites").json()
        assert listing["total"] == 1
        scan_id = listing["items"][0]["id"]
        assert listing["items"][0]["status"] == "failed"
        assert listing["items"][0]["failure_reason"] == "ai_scoring_failed"
        assert listing["items"][0]["score"] is None
        assert client.get(f"/api/v1/websites/{scan_id}/report").status_code == 409
        assert client.get(f"/api/v1/websites/{scan_id}/report.pdf").status_code == 409
    rows = asyncio.run(_read(settings, select(func.count()).select_from(WebsiteAnalysisResult)))
    assert rows == 0


def test_ai_enabled_report_includes_combined_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=SecretStr(TEST_KEY))
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch, ai=WebsiteAiScoringOutcome(AI_STATUS_AVAILABLE, None, ()))
    with _client(settings, monkeypatch) as client:
        created = client.post("/api/v1/websites", json={"url": URL})
        assert created.status_code == 201
        scan_id = created.json()["id"]
        report = client.get(f"/api/v1/websites/{scan_id}/report").json()
        assert report["ai_status"] == "available"
        assert report["ai_score"] == 0
        assert report["coverage"] == "both"
        assert report["combined_score"] == report["score"]


def test_report_includes_the_ai_narrative_when_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(
        tmp_path,
        agent_enabled=True,
        agent_api_key=SecretStr(TEST_KEY),
    )
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch)
    monkeypatch.setattr(
        website_service,
        "run_website_narrative",
        lambda context, settings: WebsiteNarrativeOutcome(
            "The URL copies PayPal and asks for a password.", "available", None
        ),
    )
    with _client(settings, monkeypatch) as client:
        created = client.post("/api/v1/websites", json={"url": URL})
        assert created.status_code == 201
        scan_id = created.json()["id"]
        report = client.get(f"/api/v1/websites/{scan_id}/report").json()
        assert report["narrative"] == "The URL copies PayPal and asks for a password."
        assert report["narrative_status"] == "available"
        assert report["narrative_reason"] is None
        assert report["narrative_reason_text"] is None
        pdf = client.get(f"/api/v1/websites/{scan_id}/report.pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")


def test_verdict_filter_narrows_the_website_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch)
    with _client(settings, monkeypatch) as client:
        first = client.post("/api/v1/websites", json={"url": "https://paypa1.com/a"}).json()
        client.post("/api/v1/websites", json={"url": "https://paypa1.com/b"})
        client.put(f"/api/v1/websites/{first['id']}/verdict", json={"verdict": "safe"})

        phishing = client.get("/api/v1/websites", params={"verdict": "malicious"}).json()
        assert phishing["total"] == 0
        safe = client.get("/api/v1/websites", params={"verdict": "safe"}).json()
        assert safe["total"] == 1
        assert safe["items"][0]["id"] == first["id"]
        none = client.get("/api/v1/websites", params={"verdict": "none"}).json()
        assert none["total"] == 1


def test_page_fetch_gap_is_visible_in_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    _patch_pipeline(monkeypatch)
    gap = _page(fetched=False, title="", text_excerpt="", error="connection_failed")
    monkeypatch.setattr(website_service, "fetch_website_page", lambda target, settings: gap)
    with _client(settings, monkeypatch) as client:
        created = client.post("/api/v1/websites", json={"url": URL})
        assert created.status_code == 201
        report = client.get(f"/api/v1/websites/{created.json()['id']}/report").json()
        assert report["page_evidence"]["fetched"] is False
        assert report["page_evidence"]["error"] == "connection_failed"
        assert not any(str(item["id"]).startswith("page_") for item in report["signals"])
