"""Integration tests for the website scan pipeline (Phases 1-4).

The providers, page fetch and AI model are faked: these tests pin storage,
the compulsory-engine boundary, the page gap record and idempotency.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from app.core.config import Settings, get_settings
from app.core.exceptions import InvestigationBlockedError, InvestigationFailedError
from app.db.target import validate_test_target
from app.models import WebsiteAnalysisResult, WebsiteScan
from app.services.analysis import website_service
from app.services.analysis.ai_score import AI_STATUS_AVAILABLE, AI_STATUS_FAILED
from app.services.analysis.website_ai_engine import (
    WebsiteAiScoringOutcome,
    WebsiteNarrativeOutcome,
)
from app.services.analysis.website_ai_score import WEBSITE_AI_POLICY_VERSION
from app.services.analysis.website_fetch import PageEvidence
from app.services.analysis.website_intel import WebsiteIntelligenceResult
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

pytestmark = pytest.mark.integration

URL = "https://paypa1.com/account/login"


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base = get_settings()
    values: dict[str, object] = {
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
        "title": "PayPal Login",
        "text_excerpt": "Sign in to confirm your account",
        "form_count": 1,
        "form_actions": ("/account/login",),
        "has_password_field": True,
        "meta_refresh": False,
        "script_count": 2,
        "redirect_count": 1,
        "hidden_field_count": 3,
        "has_password_get_form": False,
        "external_script_count": 2,
        "iframe_count": 1,
        "tls_issuer": "Test CA",
        "tls_cert_age_days": 90,
        "tls_hostname_mismatch": False,
        "error": None,
    }
    values.update(overrides)
    return PageEvidence(**values)


def _patch_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    *,
    page: PageEvidence | None = None,
    ai: WebsiteAiScoringOutcome | None = None,
) -> None:
    monkeypatch.setattr(website_service, "check_preflight", lambda settings: None)
    monkeypatch.setattr(
        website_service,
        "collect_website_intelligence",
        lambda target, settings: WebsiteIntelligenceResult(
            missing=[{"target": "otx:urls:x", "reason": "provider_timeout"}]
        ),
    )
    monkeypatch.setattr(
        website_service, "fetch_website_page", lambda target, settings: page or _page()
    )
    if ai is not None:
        monkeypatch.setattr(website_service, "run_website_ai_scoring", lambda context, settings: ai)
    else:
        monkeypatch.setattr(
            website_service,
            "run_website_ai_scoring",
            lambda context, settings: WebsiteAiScoringOutcome(
                AI_STATUS_AVAILABLE,
                None,
                (("wai_credential_harvesting", "The page asks for a password."),),
            ),
        )


async def _setup():
    base = get_settings()
    validate_test_target(base.database_url_test)
    engine = create_async_engine(base.database_url_test, pool_pre_ping=True)
    factory: async_sessionmaker[Any] = async_sessionmaker(
        engine, expire_on_commit=False, autoflush=False
    )
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "TRUNCATE website_analysis_results, website_scans, email_attachments, "
                "parsed_emails, analysis_results, audit_events, mailbox_cursor, "
                "email_evidence CASCADE"
            )
        )
    async with factory() as session, session.begin():
        scan = WebsiteScan(
            url=URL,
            host="paypa1.com",
            scheme="https",
            status="scanning",
        )
        session.add(scan)
        await session.flush()
        scan_id = scan.id
    return engine, factory, scan_id


@pytest.mark.asyncio
async def test_scan_persists_deterministic_result_and_page_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    _patch_pipeline(monkeypatch)
    settings = _settings(tmp_path)
    try:
        result = await website_service.scan_website(scan_id, factory, settings)

        async with factory() as session:
            rows = list((await session.execute(select(WebsiteAnalysisResult))).scalars())
            scan = await session.get(WebsiteScan, scan_id)
        assert len(rows) == 1
        stored = rows[0]
        assert stored.website_scan_id == scan_id
        assert stored.score == result.score
        assert stored.risk_band == result.risk_band
        assert stored.signals == result.signals
        assert stored.engine_version == result.engine_version
        assert stored.ai_status == "disabled"
        assert stored.ai_findings == []
        assert stored.narrative is None
        assert stored.narrative_status == "disabled"
        assert stored.narrative_reason == "no AI agent configured"
        assert stored.combined_score == result.score
        assert stored.combined_override is None
        assert stored.page_evidence is not None
        assert stored.page_evidence["fetched"] is True
        assert stored.page_evidence["has_password_field"] is True
        assert stored.page_evidence["redirect_count"] == 1
        assert stored.page_evidence["hidden_field_count"] == 3
        assert stored.page_evidence["external_script_count"] == 2
        assert stored.page_evidence["tls_issuer"] == "Test CA"
        assert stored.intelligence_results["missing"] == [
            {"target": "otx:urls:x", "reason": "provider_timeout"}
        ]
        signal_ids = {item["id"] for item in stored.signals}
        assert {"lookalike_domain", "url_credential_path", "page_login_form"} <= signal_ids
        assert stored.page_evidence["form_actions"] == ["/account/login"]
        assert scan is not None
        assert scan.status == "complete"
        assert scan.failure_reason is None

        # Idempotent second call returns the same result and writes no new row.
        again = await website_service.scan_website(scan_id, factory, settings)
        assert again == result
        async with factory() as session:
            count = await session.scalar(select(func.count()).select_from(WebsiteAnalysisResult))
        assert count == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ai_available_adds_bounded_points_and_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    _patch_pipeline(monkeypatch)
    settings = _settings(
        tmp_path,
        ai_scoring_enabled=True,
        agent_api_key=SecretStr("test-provider-key"),
    )
    try:
        result = await website_service.scan_website(scan_id, factory, settings)

        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
        assert stored is not None
        assert stored.ai_status == "available"
        assert stored.ai_reason is None
        # Wai_credential_harvesting starts at 15; page_login_form and
        # url_credential_path are shared evaluated signals: 15 -> 8 -> 4.
        assert stored.ai_score == 4
        assert stored.ai_findings[0]["id"] == "wai_credential_harvesting"
        assert stored.ai_findings[0]["reason"] == "The page asks for a password."
        assert stored.ai_policy_version == WEBSITE_AI_POLICY_VERSION
        assert stored.ai_engine_version == "1.0.0"
        assert stored.combined_score == min(100, result.score + 4)
        # The deterministic score is critical with the new corroboration and
        # hidden-field rules, so the override has no effect.
        assert stored.combined_band == "critical"
        assert stored.combined_override is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_narrative_is_stored_when_agent_is_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    _patch_pipeline(monkeypatch)
    monkeypatch.setattr(
        website_service,
        "run_website_narrative",
        lambda context, settings: WebsiteNarrativeOutcome(
            "The URL copies PayPal and the page asks for a password.",
            "available",
            None,
        ),
    )
    settings = _settings(
        tmp_path,
        agent_enabled=True,
        agent_api_key=SecretStr("test-provider-key"),
    )
    try:
        result = await website_service.scan_website(scan_id, factory, settings)

        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert stored is not None
        assert stored.narrative == ("The URL copies PayPal and the page asks for a password.")
        assert stored.narrative_status == "available"
        assert stored.narrative_reason is None
        assert stored.score == result.score
        assert scan is not None
        assert scan.status == "complete"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_narrative_failure_leaves_the_scan_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    _patch_pipeline(monkeypatch)

    def fail(*args: object, **kwargs: object) -> object:
        raise RuntimeError("provider down")

    monkeypatch.setattr(website_service, "run_website_narrative", fail)
    settings = _settings(
        tmp_path,
        agent_enabled=True,
        agent_api_key=SecretStr("test-provider-key"),
    )
    try:
        result = await website_service.scan_website(scan_id, factory, settings)
        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert stored is not None
        assert stored.narrative is None
        assert stored.narrative_status == "failed"
        assert stored.narrative_reason == "provider returned an unusable response"
        assert stored.score == result.score
        assert scan is not None
        assert scan.status == "complete"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ai_failure_stores_no_row_marks_failed_and_retry_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    _patch_pipeline(
        monkeypatch,
        ai=WebsiteAiScoringOutcome(AI_STATUS_FAILED, "ai_schema_invalid"),
    )
    settings = _settings(
        tmp_path,
        ai_scoring_enabled=True,
        agent_api_key=SecretStr("test-provider-key"),
    )
    try:
        with pytest.raises(InvestigationFailedError):
            await website_service.scan_website(scan_id, factory, settings)

        async with factory() as session:
            count = await session.scalar(select(func.count()).select_from(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert count == 0
        assert scan is not None
        assert scan.status == "failed"
        assert scan.failure_reason == "ai_scoring_failed"

        monkeypatch.setattr(
            website_service,
            "run_website_ai_scoring",
            lambda context, settings: WebsiteAiScoringOutcome(AI_STATUS_AVAILABLE, None, ()),
        )
        await website_service.scan_website(scan_id, factory, settings)
        async with factory() as session:
            count = await session.scalar(select(func.count()).select_from(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert count == 1
        assert scan is not None
        assert scan.status == "complete"
        assert scan.failure_reason is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_visual_analysis_is_stored_and_scored_without_html_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    page = _page(
        has_password_field=False,
        password_field_count=0,
        form_count=0,
        images=(),
        embedded_payloads=(),
    )
    _patch_pipeline(monkeypatch, page=page)
    visual = {
        "engine": "pillow+tesseract",
        "status": "evaluated",
        "enabled": True,
        "ocr_available": True,
        "limits": {"max_images": 4},
        "counts": {
            "candidate": 1,
            "selected": 1,
            "evaluated": 1,
            "duplicates": 0,
            "skipped_limit": 0,
            "failed": 0,
            "unsupported": 0,
            "ocr_unavailable": 0,
        },
        "images": [
            {
                "image_reference": "image_001",
                "source": "img",
                "url": "",
                "domain": "",
                "embedded": True,
                "declared_format": "image/png",
                "status": "evaluated",
                "status_reason": None,
                "actual_format": "PNG",
                "mime_type": "image/png",
                "width": 720,
                "height": 260,
                "perceptual_hash": "0000000000000000",
                "dominant_colors": ["#003087"],
                "ocr_status": "evaluated",
                "ocr_text": "PayPal enter your password",
                "ocr_confidence": 0.95,
                "ocr_lines": [],
                "ocr_categories": ["credential_request"],
                "brands": [
                    {
                        "name": "paypal",
                        "display_name": "PayPal",
                        "official_domain": "paypal.com",
                        "official_domains": ["paypal.com"],
                        "source": "ocr_text",
                        "domain_match": False,
                        "similarity": None,
                    }
                ],
                "brand_color_similarity": {"paypal": 0.9},
                "visual_similarity": {},
            }
        ],
    }
    monkeypatch.setattr(
        website_service, "analyze_page_images", lambda target, page, settings: visual
    )
    settings = _settings(tmp_path, website_image_enabled=True, website_visual_reference_dir=None)
    try:
        result = await website_service.scan_website(scan_id, factory, settings)
        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
        assert stored is not None
        assert stored.page_evidence is not None
        assert stored.page_evidence["visual_analysis"] == visual
        signal_ids = {item["id"] for item in stored.signals}
        assert "image_brand_impersonation" in signal_ids
        assert "image_credential_request" in signal_ids
        assert stored.score == result.score
        image_signals = [item for item in stored.signals if str(item["id"]).startswith("image_")]
        assert sum(int(item["contribution"]) for item in image_signals) == 30
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_page_fetch_failure_is_a_recorded_gap_not_a_scan_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    failed_page = PageEvidence(
        fetched=False,
        final_url=URL,
        error="connection_failed",
    )
    _patch_pipeline(monkeypatch, page=failed_page)
    settings = _settings(tmp_path)
    try:
        result = await website_service.scan_website(scan_id, factory, settings)

        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert stored is not None
        assert stored.page_evidence is not None
        assert stored.page_evidence["fetched"] is False
        assert stored.page_evidence["error"] == "connection_failed"
        assert not any(str(item["id"]).startswith("page_") for item in stored.signals)
        assert stored.score == result.score
        assert scan is not None
        assert scan.status == "complete"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_preflight_block_marks_scan_failed_without_a_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()

    def blocked(settings: Settings) -> None:
        raise InvestigationBlockedError("ai", "missing_key")

    monkeypatch.setattr(website_service, "check_preflight", blocked)
    settings = _settings(tmp_path)
    try:
        with pytest.raises(InvestigationBlockedError):
            await website_service.scan_website(scan_id, factory, settings)
        async with factory() as session:
            count = await session.scalar(select(func.count()).select_from(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert count == 0
        assert scan is not None
        assert scan.status == "failed"
        assert scan.failure_reason == "preflight_blocked"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_page_evidence_is_null_when_fetch_switch_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, factory, scan_id = await _setup()
    monkeypatch.setattr(website_service, "check_preflight", lambda settings: None)
    monkeypatch.setattr(
        website_service,
        "collect_website_intelligence",
        lambda target, settings: WebsiteIntelligenceResult(),
    )
    settings = _settings(tmp_path, website_fetch_enabled=False)
    try:
        await website_service.scan_website(scan_id, factory, settings)
        async with factory() as session:
            stored = await session.scalar(select(WebsiteAnalysisResult))
            scan = await session.get(WebsiteScan, scan_id)
        assert stored is not None
        assert stored.page_evidence is None
        assert scan is not None
        assert scan.status == "complete"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_unknown_scan_raises_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.exceptions import NotFoundError

    engine, factory, _ = await _setup()
    try:
        with pytest.raises(NotFoundError):
            await website_service.scan_website(UUID(int=999), factory, _settings(tmp_path))
    finally:
        await engine.dispose()
