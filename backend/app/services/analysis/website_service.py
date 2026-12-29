"""Website scan pipeline: preflight, deterministic, intel, fetch, AI, persist.

Mirrors the email service boundary. External work runs in worker threads and
outside database transactions. Both engines are compulsory when
``ai_scoring_enabled`` is on: a failure stores no result row, sets the scan
status to ``failed`` with a machine reason, and lets the operator retry. Page
fetch failure is a recorded gap (``page_evidence.error``), not a scan failure.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import Settings, get_settings
from app.core.exceptions import InvestigationBlockedError, InvestigationFailedError, NotFoundError
from app.models import WebsiteAnalysisResult, WebsiteScan
from app.models.analysis_result import (
    NARRATIVE_DISABLED,
    NARRATIVE_FAILED,
    NARRATIVE_UNAVAILABLE,
)
from app.models.website_scan import STATUS_COMPLETE, STATUS_DELETED, STATUS_FAILED
from app.services.analysis.ai_score import (
    AI_REASON_DISABLED,
    AI_STATUS_AVAILABLE,
    AI_STATUS_DISABLED,
    AI_STATUS_UNAVAILABLE,
)
from app.services.analysis.preflight import check_preflight
from app.services.analysis.progress import (
    STAGE_AI_SCORING,
    STAGE_INTELLIGENCE_REPUTATION,
    STAGE_NARRATIVE,
    STAGE_PREFLIGHT,
    STAGE_SCORING,
    STAGE_SIGNALS,
    STAGE_WEBSITE_PAGE,
)
from app.services.analysis.website_ai_engine import (
    WebsiteAiEvidenceContext,
    WebsiteAiScoringOutcome,
    WebsiteNarrativeContext,
    WebsiteNarrativeOutcome,
    run_website_ai_scoring,
    run_website_narrative,
)
from app.services.analysis.website_ai_score import (
    WEBSITE_AI_ENGINE_VERSION,
    WEBSITE_AI_POLICY_VERSION,
    combine_website_risk,
    score_website_ai_findings,
)
from app.services.analysis.website_fetch import PageEvidence, fetch_website_page
from app.services.analysis.website_intel import (
    WebsiteIntelligenceResult,
    collect_website_intelligence,
)
from app.services.analysis.website_resources import (
    ResourceAnalysis,
    analyze_external_resources,
    resource_summary,
)
from app.services.analysis.website_score import (
    WebsiteScoreResult,
    build_website_score_result,
)
from app.services.analysis.website_signals import (
    evaluate_website_corroboration,
    evaluate_website_intelligence_signals,
    evaluate_website_page_signals,
    evaluate_website_signals,
)
from app.services.analysis.website_url import WebsiteTarget, normalize_website_url
from app.services.analysis.website_visual import analyze_page_images

SessionFactory = async_sessionmaker[Any]

FAILURE_PREFLIGHT = "preflight_blocked"
FAILURE_INVESTIGATION = "investigation_failed"
FAILURE_AI = "ai_scoring_failed"


async def _mark_failed(session_factory: SessionFactory, scan_id: UUID, reason: str) -> None:
    async with session_factory() as session, session.begin():
        scan = await session.get(WebsiteScan, scan_id)
        if scan is None or scan.status == STATUS_DELETED:
            return
        scan.status = STATUS_FAILED
        scan.failure_reason = reason[:64]


def _stored_result(existing: WebsiteAnalysisResult) -> WebsiteScoreResult:
    return WebsiteScoreResult(
        score=existing.score,
        risk_band=existing.risk_band,
        signals=list(existing.signals),
        engine_version=existing.engine_version,
    )


def _merge_resource_analysis(page: PageEvidence, analysis: ResourceAnalysis) -> PageEvidence:
    """Merge external text-resource observations into existing page facts."""
    scripts = analysis.script_facts
    css = analysis.css_facts
    extracted = list(page.extracted_urls)
    for url in scripts.extracted_urls:
        if url not in extracted and len(extracted) < 30:
            extracted.append(url)

    def _merge_urls(
        current: tuple[str, ...], extra: tuple[str, ...], limit: int = 10
    ) -> tuple[str, ...]:
        merged = list(current)
        for url in extra:
            if url not in merged and len(merged) < limit:
                merged.append(url)
        return tuple(merged)

    return replace(
        page,
        js_obfuscation_count=page.js_obfuscation_count + scripts.obfuscation_indicators,
        js_encoded_string_count=page.js_encoded_string_count + scripts.encoded_string_count,
        js_decoded_url_count=page.js_decoded_url_count + scripts.decoded_url_count,
        js_eval_count=page.js_eval_count + scripts.eval_count,
        js_document_write_count=page.js_document_write_count + scripts.document_write_count,
        js_dynamic_script_count=page.js_dynamic_script_count + scripts.dynamic_script_count,
        js_dynamic_external_script_count=(
            page.js_dynamic_external_script_count + scripts.dynamic_external_script_count
        ),
        js_redirect_count=page.js_redirect_count + scripts.redirect_count,
        js_external_redirect_count=page.js_external_redirect_count
        + scripts.external_redirect_count,
        js_cookie_storage_count=page.js_cookie_storage_count + scripts.cookie_storage_count,
        js_credential_collection=page.js_credential_collection or scripts.credential_collection,
        script_form_destinations=_merge_urls(
            page.script_form_destinations, scripts.form_destination_urls
        ),
        script_submit_urls=_merge_urls(page.script_submit_urls, scripts.submit_urls),
        extracted_urls=tuple(extracted),
        css_hidden_rule_count=page.css_hidden_rule_count + css.hidden_rule_count,
        css_offscreen_rule_count=page.css_offscreen_rule_count + css.offscreen_rule_count,
        css_overlay_rule_count=page.css_overlay_rule_count + css.overlay_rule_count,
        resource_analysis=resource_summary(analysis),
    )


def _ai_context(
    target: WebsiteTarget,
    page: PageEvidence,
    signals: list[dict[str, object]],
    intelligence: WebsiteIntelligenceResult,
) -> WebsiteAiEvidenceContext:
    return WebsiteAiEvidenceContext(
        url=target.url,
        host=target.host,
        scheme=target.scheme,
        path=target.path,
        title=page.title,
        text_excerpt=page.text_excerpt,
        page_fetched=page.fetched,
        page_error=page.error,
        has_password_field=page.has_password_field,
        form_count=page.form_count,
        form_actions=page.form_actions,
        script_form_destinations=page.script_form_destinations,
        script_submit_urls=page.script_submit_urls,
        meta_refresh=page.meta_refresh,
        script_count=page.script_count,
        signals=tuple(signals),
        domains=tuple(intelligence.domains.keys()),
        url_reports=tuple(intelligence.urls.keys()),
        vt_urls=tuple(intelligence.vt_urls.keys()),
        registrations=tuple(intelligence.registrations.keys()),
        dns_hosts=tuple(intelligence.dns.keys()),
        missing=tuple(dict(item) for item in intelligence.missing),
        password_field_count=page.password_field_count,
        email_field_count=page.email_field_count,
        username_field_count=page.username_field_count,
        hidden_element_count=page.hidden_element_count,
        hidden_auth_form=page.hidden_auth_form,
        external_iframe_count=page.external_iframe_count,
        suspicious_event_handler_count=page.suspicious_event_handler_count,
        inline_script_count=page.inline_script_count,
        js_obfuscation_count=page.js_obfuscation_count,
        js_encoded_string_count=page.js_encoded_string_count,
        js_eval_count=page.js_eval_count,
        js_document_write_count=page.js_document_write_count,
        js_dynamic_script_count=page.js_dynamic_script_count,
        js_redirect_count=page.js_redirect_count,
        js_cookie_storage_count=page.js_cookie_storage_count,
        js_credential_collection=page.js_credential_collection,
        extracted_urls=page.extracted_urls,
        image_count=page.image_count,
        external_image_count=page.external_image_count,
        external_resource_domains=page.external_resource_domains,
        css_overlay_rule_count=page.css_overlay_rule_count,
        visual_analysis=dict(page.visual_analysis),
        resource_analysis=dict(page.resource_analysis),
    )


async def store_website_narrative(
    analysis_id: UUID,
    session_factory: SessionFactory,
    narrative: str | None,
    status: str,
    reason: str | None,
) -> None:
    """Update only the three supplementary narrative columns for one row."""
    statement = (
        update(WebsiteAnalysisResult)
        .where(WebsiteAnalysisResult.id == analysis_id)
        .values(narrative=narrative, narrative_status=status, narrative_reason=reason)
    )
    async with session_factory() as session, session.begin():
        await session.execute(statement)


async def _score_with_ai(
    settings: Settings,
    target: WebsiteTarget,
    page: PageEvidence,
    signals: list[dict[str, object]],
    intelligence: WebsiteIntelligenceResult,
) -> WebsiteAiScoringOutcome:
    if not settings.ai_scoring_enabled:
        return WebsiteAiScoringOutcome(AI_STATUS_DISABLED, AI_REASON_DISABLED)
    context = _ai_context(target, page, signals, intelligence)
    try:
        return await asyncio.to_thread(run_website_ai_scoring, context, settings)
    except Exception:
        return WebsiteAiScoringOutcome(AI_STATUS_UNAVAILABLE, "ai_unavailable")


async def scan_website(
    scan_id: UUID,
    session_factory: SessionFactory,
    settings: Settings | None = None,
    progress: Callable[[str], None] | None = None,
) -> WebsiteScoreResult:
    """Run the website scan pipeline for one stored scan row.

    Returns the authoritative deterministic result. A second call with a stored
    result is idempotent. A failure marks the scan failed and re-raises.
    """
    async with session_factory() as session:
        scan = await session.get(WebsiteScan, scan_id)
        if scan is None or scan.status == STATUS_DELETED:
            raise NotFoundError
        existing = await session.scalar(
            select(WebsiteAnalysisResult).where(WebsiteAnalysisResult.website_scan_id == scan_id)
        )
        if existing is not None:
            return _stored_result(existing)
        stored_url = scan.url

    resolved = settings or get_settings()

    try:
        if progress is not None:
            progress(STAGE_PREFLIGHT)
        await asyncio.to_thread(check_preflight, resolved)
    except InvestigationBlockedError:
        await _mark_failed(session_factory, scan_id, FAILURE_PREFLIGHT)
        raise
    except Exception as exc:
        await _mark_failed(session_factory, scan_id, FAILURE_PREFLIGHT)
        raise InvestigationFailedError from exc

    try:
        target = normalize_website_url(stored_url)
        if progress is not None:
            progress(STAGE_SIGNALS)
        signals = evaluate_website_signals(target)
        if progress is not None:
            progress(STAGE_INTELLIGENCE_REPUTATION)
        intelligence = await asyncio.to_thread(collect_website_intelligence, target, resolved)
        signals = [
            *signals,
            *evaluate_website_intelligence_signals(target, intelligence),
        ]
        if progress is not None:
            progress(STAGE_WEBSITE_PAGE)
        page = await asyncio.to_thread(fetch_website_page, target, resolved)
        if page.fetched:
            if resolved.website_resource_enabled and (
                page.script_sources or page.stylesheet_sources
            ):
                resources = await asyncio.to_thread(
                    analyze_external_resources,
                    page.final_url or target.url,
                    page.script_sources,
                    page.stylesheet_sources,
                    resolved,
                )
                page = _merge_resource_analysis(page, resources)
            visual = await asyncio.to_thread(analyze_page_images, target, page, resolved)
            page = replace(page, visual_analysis=visual)
        signals = [*signals, *evaluate_website_page_signals(target, page)]
        signals = [*signals, *evaluate_website_corroboration(signals)]
        if progress is not None:
            progress(STAGE_SCORING)
        result = build_website_score_result(signals)
    except Exception as exc:
        await _mark_failed(session_factory, scan_id, FAILURE_INVESTIGATION)
        raise InvestigationFailedError from exc

    if progress is not None and resolved.ai_scoring_enabled:
        progress(STAGE_AI_SCORING)
    outcome = await _score_with_ai(resolved, target, page, result.signals, intelligence)
    if resolved.ai_scoring_enabled and outcome.status != AI_STATUS_AVAILABLE:
        await _mark_failed(session_factory, scan_id, FAILURE_AI)
        raise InvestigationFailedError

    reasons = dict(outcome.findings)
    evaluated_ids = [str(item["id"]) for item in result.signals if item.get("evaluated") is True]
    if outcome.status == AI_STATUS_AVAILABLE:
        ai_table = score_website_ai_findings(reasons.keys(), evaluated_ids)
        ai_payload = [
            {**entry, "reason": reasons.get(str(entry["id"]), "")} for entry in ai_table.findings
        ]
        ai_score_value: int | None = ai_table.points
    else:
        ai_payload = []
        ai_score_value = None
    combined = combine_website_risk(
        result.score,
        result.signals,
        ai_score_value,
        outcome.status,
        reasons.keys(),
    )
    page_payload = page.as_dict() if resolved.website_fetch_enabled else None
    if resolved.agent_enabled:
        narrative_status, narrative_reason = NARRATIVE_UNAVAILABLE, "investigation pending"
    else:
        narrative_status, narrative_reason = NARRATIVE_DISABLED, "no AI agent configured"

    analysis_id: UUID | None = None
    try:
        async with session_factory() as session, session.begin():
            existing = await session.scalar(
                select(WebsiteAnalysisResult).where(
                    WebsiteAnalysisResult.website_scan_id == scan_id
                )
            )
            if existing is None:
                row = WebsiteAnalysisResult(
                    website_scan_id=scan_id,
                    score=result.score,
                    risk_band=result.risk_band,
                    signals=result.signals,
                    intelligence_results=intelligence.as_dict(),
                    page_evidence=page_payload,
                    narrative=None,
                    narrative_status=narrative_status,
                    narrative_reason=narrative_reason,
                    ai_status=outcome.status,
                    ai_reason=outcome.reason,
                    ai_score=ai_score_value,
                    ai_findings=ai_payload,
                    combined_score=combined.combined_score,
                    combined_band=combined.combined_band,
                    combined_override=combined.override,
                    ai_policy_version=WEBSITE_AI_POLICY_VERSION,
                    ai_engine_version=WEBSITE_AI_ENGINE_VERSION,
                    engine_version=result.engine_version,
                )
                session.add(row)
                await session.flush()
                analysis_id = row.id
                scan_row = await session.get(WebsiteScan, scan_id)
                if scan_row is not None and scan_row.status != STATUS_DELETED:
                    scan_row.status = STATUS_COMPLETE
                    scan_row.failure_reason = None
    except IntegrityError:
        async with session_factory() as check:
            winner = await check.scalar(
                select(WebsiteAnalysisResult).where(
                    WebsiteAnalysisResult.website_scan_id == scan_id
                )
            )
        if winner is None:
            raise
        return result

    if analysis_id is not None and resolved.agent_enabled:
        if progress is not None:
            progress(STAGE_NARRATIVE)
        narrative_context = WebsiteNarrativeContext(
            url=target.url,
            host=target.host,
            deterministic_score=result.score,
            deterministic_band=result.risk_band,
            combined_score=combined.combined_score,
            combined_band=combined.combined_band,
            ai_findings=tuple(ai_payload),
            evidence=_ai_context(target, page, result.signals, intelligence),
        )
        try:
            narrative_outcome = await asyncio.to_thread(
                run_website_narrative, narrative_context, resolved
            )
        except Exception:
            narrative_outcome = WebsiteNarrativeOutcome(
                None, NARRATIVE_FAILED, "provider returned an unusable response"
            )
        await store_website_narrative(
            analysis_id,
            session_factory,
            narrative_outcome.narrative,
            narrative_outcome.status,
            narrative_outcome.reason,
        )
    return result


__all__ = ["scan_website"]
