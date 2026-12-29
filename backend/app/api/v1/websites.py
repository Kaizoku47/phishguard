"""Local website scanner endpoints.

A website scan stores one normalized URL and one result. No raw page bytes are
returned or stored: page evidence is the bounded title, text excerpt and form
facts only. The URL is data in every response; the UI renders it defanged.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from app.api.dependencies import SessionFactoryDep, SettingsDep
from app.api.v1.analysis import (
    AiFindingSchema,
    DnsSchema,
    MissingEvidenceSchema,
    RegistrationSchema,
    ReputationEntrySchema,
    SignalSchema,
    VtHashSchema,
    _dns_entries,
    _iso,
    _missing_entries,
    _registration_entries,
    _reputation_entries,
    _vt_hash_entries,
)
from app.core.exceptions import (
    AnalysisNotPerformedError,
    EvidenceStorageError,
    NotFoundError,
)
from app.models import AuditEvent, WebsiteAnalysisResult, WebsiteScan
from app.models.audit_event import EVENT_ANALYST_VERDICT_SET, EVENT_DELETED
from app.models.website_scan import (
    STATUS_COMPLETE,
    STATUS_DELETED,
    STATUS_SCANNING,
)
from app.services.analysis.reasons import reason_text
from app.services.analysis.signals import missing_evidence as build_missing_evidence
from app.services.analysis.website_service import scan_website
from app.services.analysis.website_url import InvalidWebsiteUrlError, normalize_website_url
from app.services.report.website import (
    assemble_website_report_snapshot,
    render_website_report_pdf,
)

logger = logging.getLogger(__name__)

router = APIRouter()


class WebsiteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str


class WebsiteCreateResponse(BaseModel):
    id: UUID
    status: str
    url: str
    score: int
    risk_band: str


class WebsiteListItem(BaseModel):
    id: UUID
    url: str
    host: str
    scheme: str
    received_at: str | None = None
    status: str
    failure_reason: str | None = None
    score: int | None = None
    risk_band: str | None = None
    combined_score: int | None = None
    combined_band: str | None = None
    ai_status: str | None = None
    analyst_verdict: str | None = None


class WebsiteListResponse(BaseModel):
    items: list[WebsiteListItem]
    total: int
    limit: int
    offset: int


class WebsiteStatusResponse(BaseModel):
    id: UUID
    url: str
    host: str
    scheme: str
    status: str
    failure_reason: str | None = None
    received_at: str | None = None
    updated_at: str | None = None
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None


class WebsiteVerdictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["malicious", "safe", "needs_review"] | None


class WebsiteVerdictResponse(BaseModel):
    website_id: UUID
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None


class WebsiteDeleteResponse(BaseModel):
    id: UUID
    status: str


class PageEvidenceSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fetched: bool = False
    final_url: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    title: str = ""
    text_excerpt: str = ""
    form_count: int = 0
    form_actions: list[str] = []
    script_form_destinations: list[str] = []
    script_submit_urls: list[str] = []
    has_password_field: bool = False
    meta_refresh: bool = False
    script_count: int = 0
    redirect_count: int = 0
    hidden_field_count: int = 0
    has_password_get_form: bool = False
    external_script_count: int = 0
    iframe_count: int = 0
    tls_issuer: str = ""
    tls_cert_age_days: int | None = None
    tls_hostname_mismatch: bool = False
    error: str | None = None
    rendered_content_gap: bool = False
    rendered_content_gap_reason: str = ""
    password_field_count: int = 0
    email_field_count: int = 0
    username_field_count: int = 0
    hidden_element_count: int = 0
    offscreen_element_count: int = 0
    tiny_element_count: int = 0
    hidden_auth_form: bool = False
    external_iframe_count: int = 0
    meta_refresh_target: str = ""
    event_handler_count: int = 0
    suspicious_event_handler_count: int = 0
    inline_script_count: int = 0
    external_css_count: int = 0
    js_obfuscation_count: int = 0
    js_encoded_string_count: int = 0
    js_decoded_url_count: int = 0
    js_eval_count: int = 0
    js_document_write_count: int = 0
    js_dynamic_script_count: int = 0
    js_dynamic_external_script_count: int = 0
    js_redirect_count: int = 0
    js_external_redirect_count: int = 0
    js_cookie_storage_count: int = 0
    js_credential_collection: bool = False
    extracted_urls: list[str] = []
    image_count: int = 0
    external_image_count: int = 0
    image_domains: list[str] = []
    images: list[dict[str, Any]] = []
    resource_relationships: list[dict[str, Any]] = []
    external_resource_domains: list[str] = []
    css_hidden_rule_count: int = 0
    css_offscreen_rule_count: int = 0
    css_overlay_rule_count: int = 0
    visual_analysis: dict[str, Any] = {}
    script_sources: list[str] = []
    stylesheet_sources: list[str] = []
    resource_analysis: dict[str, Any] = {}


class WebsiteIntelligenceSchema(BaseModel):
    domains: dict[str, ReputationEntrySchema] = {}
    urls: dict[str, ReputationEntrySchema] = {}
    vt_urls: dict[str, VtHashSchema] = {}
    registrations: dict[str, RegistrationSchema] = {}
    dns: dict[str, DnsSchema] = {}
    missing: list[MissingEvidenceSchema] = []


class WebsiteReportResponse(BaseModel):
    website_id: UUID
    url: str
    host: str
    scheme: str
    status: str
    received_at: str | None = None
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None
    score: int
    risk_band: str
    combined_score: int
    combined_band: str
    combined_override: str | None = None
    coverage: str = "deterministic_only"
    ai_status: str = "disabled"
    ai_reason: str | None = None
    ai_score: int | None = None
    ai_findings: list[AiFindingSchema] = []
    ai_policy_version: str | None = None
    ai_engine_version: str | None = None
    signals: list[SignalSchema]
    missing_evidence: list[MissingEvidenceSchema]
    intelligence: WebsiteIntelligenceSchema
    page_evidence: PageEvidenceSchema | None = None
    narrative: str | None = None
    narrative_status: str = "disabled"
    narrative_reason: str | None = None
    narrative_reason_text: str | None = None
    engine_version: str
    created_at: str


def _iso_optional(value: Any) -> str | None:
    return _iso(value) if value is not None else None


async def _load_scan(session_factory: Any, website_id: UUID) -> WebsiteScan:
    async with session_factory() as session:
        scan = await session.get(WebsiteScan, website_id)
    if scan is None or scan.status == STATUS_DELETED:
        raise NotFoundError
    return scan


@router.post("/websites", response_model=WebsiteCreateResponse, status_code=201)
async def create_website_scan(
    payload: WebsiteCreateRequest,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> WebsiteCreateResponse:
    """Validate the URL, store one scan row, then run the pipeline."""
    try:
        target = normalize_website_url(payload.url)
    except InvalidWebsiteUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    async with session_factory() as session, session.begin():
        scan = WebsiteScan(
            url=target.url,
            host=target.host,
            scheme=target.scheme,
            status=STATUS_SCANNING,
        )
        session.add(scan)
        await session.flush()
        scan_id = scan.id

    result = await scan_website(scan_id, session_factory, settings)
    return WebsiteCreateResponse(
        id=scan_id,
        status=STATUS_COMPLETE,
        url=target.url,
        score=result.score,
        risk_band=result.risk_band,
    )


@router.get("/websites", response_model=WebsiteListResponse)
async def list_websites(
    session_factory: SessionFactoryDep,
    verdict: Literal["malicious", "safe", "needs_review", "none"] | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> WebsiteListResponse:
    """List website scans, newest first. Deleted scans are excluded."""
    filters = [WebsiteScan.status != STATUS_DELETED]
    if verdict is not None:
        filters.append(
            WebsiteScan.analyst_verdict.is_(None)
            if verdict == "none"
            else WebsiteScan.analyst_verdict == verdict
        )
    async with session_factory() as session:
        total = (
            await session.scalar(select(func.count()).select_from(WebsiteScan).where(*filters))
        ) or 0
        rows = (
            await session.execute(
                select(WebsiteScan, WebsiteAnalysisResult)
                .outerjoin(
                    WebsiteAnalysisResult,
                    WebsiteAnalysisResult.website_scan_id == WebsiteScan.id,
                )
                .where(*filters)
                .order_by(WebsiteScan.received_at.desc(), WebsiteScan.id.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()
    items = [
        WebsiteListItem(
            id=scan.id,
            url=scan.url,
            host=scan.host,
            scheme=scan.scheme,
            received_at=_iso_optional(scan.received_at),
            status=scan.status,
            failure_reason=scan.failure_reason,
            score=analysis.score if analysis is not None else None,
            risk_band=analysis.risk_band if analysis is not None else None,
            combined_score=(
                (analysis.combined_score if analysis.combined_score is not None else analysis.score)
                if analysis is not None
                else None
            ),
            combined_band=(
                (analysis.combined_band or analysis.risk_band) if analysis is not None else None
            ),
            ai_status=analysis.ai_status if analysis is not None else None,
            analyst_verdict=scan.analyst_verdict,
        )
        for scan, analysis in rows
    ]
    return WebsiteListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/websites/{website_id}", response_model=WebsiteStatusResponse)
async def website_status(
    website_id: UUID, session_factory: SessionFactoryDep
) -> WebsiteStatusResponse:
    scan = await _load_scan(session_factory, website_id)
    return WebsiteStatusResponse(
        id=scan.id,
        url=scan.url,
        host=scan.host,
        scheme=scan.scheme,
        status=scan.status,
        failure_reason=scan.failure_reason,
        received_at=_iso_optional(scan.received_at),
        updated_at=_iso_optional(scan.updated_at),
        analyst_verdict=scan.analyst_verdict,
        analyst_verdict_at=_iso_optional(scan.analyst_verdict_at),
    )


@router.get("/websites/{website_id}/report", response_model=WebsiteReportResponse)
async def website_report(
    website_id: UUID, session_factory: SessionFactoryDep
) -> WebsiteReportResponse:
    scan = await _load_scan(session_factory, website_id)
    async with session_factory() as session:
        analysis = await session.scalar(
            select(WebsiteAnalysisResult).where(WebsiteAnalysisResult.website_scan_id == website_id)
        )
    if analysis is None:
        raise AnalysisNotPerformedError

    signals = [SignalSchema(**item) for item in (analysis.signals or [])]
    intel = analysis.intelligence_results or {}
    missing_evidence = [
        MissingEvidenceSchema(
            target=item["target"],
            reason=item["reason"],
            reason_text=item["reason"][:400],
        )
        for item in build_missing_evidence(signals)
    ]
    ai_status = str(analysis.ai_status or "disabled")
    return WebsiteReportResponse(
        website_id=website_id,
        url=scan.url,
        host=scan.host,
        scheme=scan.scheme,
        status=scan.status,
        received_at=_iso_optional(scan.received_at),
        analyst_verdict=scan.analyst_verdict,
        analyst_verdict_at=_iso_optional(scan.analyst_verdict_at),
        score=analysis.score,
        risk_band=analysis.risk_band,
        combined_score=(
            analysis.combined_score if analysis.combined_score is not None else analysis.score
        ),
        combined_band=analysis.combined_band or analysis.risk_band,
        combined_override=analysis.combined_override,
        coverage="both" if ai_status == "available" else "deterministic_only",
        ai_status=ai_status,
        ai_reason=analysis.ai_reason,
        ai_score=analysis.ai_score,
        ai_findings=[AiFindingSchema.model_validate(item) for item in (analysis.ai_findings or [])],
        ai_policy_version=analysis.ai_policy_version,
        ai_engine_version=analysis.ai_engine_version,
        signals=signals,
        missing_evidence=missing_evidence,
        intelligence=WebsiteIntelligenceSchema(
            domains=_reputation_entries(intel.get("domains")),
            urls=_reputation_entries(intel.get("urls")),
            vt_urls=_vt_hash_entries(intel.get("vt_urls")),
            registrations=_registration_entries(intel.get("registrations")),
            dns=_dns_entries(intel.get("dns")),
            missing=_missing_entries(intel.get("missing")),
        ),
        page_evidence=(
            PageEvidenceSchema.model_validate(analysis.page_evidence)
            if isinstance(analysis.page_evidence, dict)
            else None
        ),
        narrative=analysis.narrative,
        narrative_status=analysis.narrative_status,
        narrative_reason=analysis.narrative_reason,
        narrative_reason_text=(
            reason_text(analysis.narrative_reason) if analysis.narrative_reason else None
        ),
        engine_version=analysis.engine_version,
        created_at=_iso_optional(analysis.created_at) or "",
    )


@router.put("/websites/{website_id}/verdict", response_model=WebsiteVerdictResponse)
async def set_website_verdict(
    website_id: UUID,
    payload: WebsiteVerdictRequest,
    session_factory: SessionFactoryDep,
) -> WebsiteVerdictResponse:
    """Record the human label on the scan row; it never changes the score."""
    async with session_factory() as session, session.begin():
        scan = await session.get(WebsiteScan, website_id)
        if scan is None or scan.status == STATUS_DELETED:
            raise NotFoundError
        recorded_at = datetime.now(UTC) if payload.verdict is not None else None
        scan.analyst_verdict = payload.verdict
        scan.analyst_verdict_at = recorded_at
        session.add(
            AuditEvent(
                event_type=EVENT_ANALYST_VERDICT_SET,
                website_scan_id=scan.id,
                detail={"verdict": payload.verdict},
                actor="operator",
            )
        )
    return WebsiteVerdictResponse(
        website_id=website_id,
        analyst_verdict=payload.verdict,
        analyst_verdict_at=_iso_optional(recorded_at),
    )


@router.delete("/websites/{website_id}", response_model=WebsiteDeleteResponse)
async def delete_website(
    website_id: UUID, session_factory: SessionFactoryDep
) -> WebsiteDeleteResponse:
    """Soft-delete the scan and write one audit event."""
    async with session_factory() as session, session.begin():
        scan = await session.get(WebsiteScan, website_id)
        if scan is None or scan.status == STATUS_DELETED:
            raise NotFoundError
        scan.status = STATUS_DELETED
        scan.deleted_at = datetime.now(UTC)
        session.add(
            AuditEvent(
                event_type=EVENT_DELETED,
                website_scan_id=scan.id,
                detail={"subject": "website_scan"},
                actor="operator",
            )
        )
    return WebsiteDeleteResponse(id=website_id, status=STATUS_DELETED)


@router.get("/websites/{website_id}/report.pdf", response_class=Response)
async def export_website_report_pdf(
    website_id: UUID, session_factory: SessionFactoryDep
) -> Response:
    try:
        snapshot = await assemble_website_report_snapshot(website_id, session_factory)
        pdf_bytes = await asyncio.to_thread(render_website_report_pdf, snapshot)
    except (NotFoundError, AnalysisNotPerformedError, EvidenceStorageError):
        raise
    except Exception:
        logger.exception("Website PDF export failed for %s", website_id)
        raise HTTPException(status_code=500, detail="Report export failed.") from None
    filename = f"PHISHGUARD-Website-{website_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
