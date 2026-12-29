"""Read-only website report snapshot and static PDF export.

The website report has its own snapshot and renderer so no email fields
(subject, sender, attachments) leak into a website PDF and no website field
changes the email export. Every value comes from persisted records addressed
by the scan UUID. A URL is always rendered as defanged text, never a link.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.exceptions import AnalysisNotPerformedError, NotFoundError
from app.models import WebsiteAnalysisResult, WebsiteScan
from app.models.website_scan import STATUS_DELETED
from app.services.analysis.signals import missing_evidence as build_missing_evidence
from app.services.report.pdf import (
    _LINE,
    _MUTED,
    BODY,
    FOOTER_LINE_Y,
    FOOTER_MARGIN,
    FOOTER_TEXT_Y,
    NOTE,
    SUBTITLE,
    TITLE,
    NumberedCanvas,
    _defang,
    _fit_footer_text,
    _grid_table,
    _heading,
    _kv_table,
    _p,
    analyst_verdict_label,
    signal_status,
)
from app.services.report.snapshot import (
    ExportAiFinding,
    ExportDns,
    ExportMissingEvidence,
    ExportRegistration,
    ExportReputation,
    ExportSignal,
    ExportVtHash,
    _ai_findings,
    _dns,
    _iso,
    _missing,
    _registrations,
    _reputations,
    _signals,
    _vt_hashes,
)

SessionFactory = async_sessionmaker[AsyncSession]


class WebsitePageEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fetched: bool = False
    final_url: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    title: str = ""
    text_excerpt: str = ""
    form_count: int = 0
    form_actions: list[str] = Field(default_factory=list)
    script_form_destinations: list[str] = Field(default_factory=list)
    script_submit_urls: list[str] = Field(default_factory=list)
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
    extracted_urls: list[str] = Field(default_factory=list)
    image_count: int = 0
    external_image_count: int = 0
    image_domains: list[str] = Field(default_factory=list)
    images: list[dict[str, Any]] = Field(default_factory=list)
    resource_relationships: list[dict[str, Any]] = Field(default_factory=list)
    external_resource_domains: list[str] = Field(default_factory=list)
    css_hidden_rule_count: int = 0
    css_offscreen_rule_count: int = 0
    css_overlay_rule_count: int = 0
    visual_analysis: dict[str, Any] = Field(default_factory=dict)
    script_sources: list[str] = Field(default_factory=list)
    stylesheet_sources: list[str] = Field(default_factory=list)
    resource_analysis: dict[str, Any] = Field(default_factory=dict)


class WebsiteIntelligence(BaseModel):
    domains: dict[str, ExportReputation] = Field(default_factory=dict)
    urls: dict[str, ExportReputation] = Field(default_factory=dict)
    vt_urls: dict[str, ExportVtHash] = Field(default_factory=dict)
    registrations: dict[str, ExportRegistration] = Field(default_factory=dict)
    dns: dict[str, ExportDns] = Field(default_factory=dict)
    missing: list[ExportMissingEvidence] = Field(default_factory=list)


class WebsiteReportSnapshot(BaseModel):
    website_id: str
    generated_at: str
    url: str
    host: str
    scheme: str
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
    ai_findings: list[ExportAiFinding] = Field(default_factory=list)
    ai_policy_version: str | None = None
    ai_engine_version: str | None = None
    engine_version: str
    created_at: str
    signals: list[ExportSignal] = Field(default_factory=list)
    missing_evidence: list[ExportMissingEvidence] = Field(default_factory=list)
    intelligence: WebsiteIntelligence = Field(default_factory=WebsiteIntelligence)
    page_evidence: WebsitePageEvidence | None = None
    narrative: str | None = None
    narrative_status: str = "disabled"
    narrative_reason: str | None = None


def _visual_count_text(page: WebsitePageEvidence | None, *keys: str) -> str:
    if page is None:
        return ""
    visual = page.visual_analysis if isinstance(page.visual_analysis, dict) else {}
    counts = visual.get("counts") if isinstance(visual.get("counts"), dict) else {}
    return " / ".join(str(counts.get(key, 0)) for key in keys)


def _visual_layout_summary(item: dict[str, Any]) -> str:
    parts: list[str] = []
    typography = item.get("typography")
    if isinstance(typography, dict) and typography.get("line_count"):
        parts.append(
            f"{typography.get('alignment') or 'mixed'} text, "
            f"{typography.get('line_count')} line(s), "
            f"{typography.get('heading_line_count') or 0} heading(s)"
        )
    layout = item.get("layout")
    if isinstance(layout, dict) and layout.get("theme"):
        parts.append(
            f"{layout.get('theme')} theme, "
            f"{layout.get('content_bands') or 0} band(s), "
            f"{layout.get('horizontal_dividers') or 0}/{layout.get('vertical_dividers') or 0} "
            "dividers"
        )
    appearance = item.get("interface_appearance")
    if isinstance(appearance, dict):
        indicators = appearance.get("indicators")
        if isinstance(indicators, list) and indicators:
            parts.append(", ".join(str(value) for value in indicators[:3]))
    return "; ".join(parts)[:160]


def _visual_images(page: WebsitePageEvidence | None) -> list[dict[str, Any]]:
    if page is None:
        return []
    visual = page.visual_analysis if isinstance(page.visual_analysis, dict) else {}
    images = visual.get("images")
    if not isinstance(images, list):
        return []
    return [item for item in images if isinstance(item, dict)]


def _narrative_text(snapshot: WebsiteReportSnapshot) -> str:
    if snapshot.narrative_status == "available" and snapshot.narrative:
        return snapshot.narrative
    if snapshot.narrative_status in {"unavailable", "failed"}:
        return (
            "AI-generated narrative is currently unavailable. "
            "The deterministic investigation results are still available."
        )
    if snapshot.narrative_status == "disabled":
        return (
            "AI-generated narrative is disabled. "
            "The deterministic investigation results are still available."
        )
    return "No supplementary narrative was returned for this investigation."


def _ai_summary(snapshot: WebsiteReportSnapshot) -> str:
    if snapshot.ai_status == "available":
        return (
            f"available, {snapshot.ai_score or 0} AI point(s), policy "
            f"{snapshot.ai_policy_version or 'Not available'}"
        )
    return snapshot.ai_status + (f" ({snapshot.ai_reason})" if snapshot.ai_reason else "")


async def assemble_website_report_snapshot(
    website_id: UUID, session_factory: SessionFactory
) -> WebsiteReportSnapshot:
    """Load one scan's persisted result without mutating it."""
    async with session_factory() as session:
        scan = await session.get(WebsiteScan, website_id)
        if scan is None or scan.status == STATUS_DELETED:
            raise NotFoundError
        analysis = await session.scalar(
            select(WebsiteAnalysisResult).where(WebsiteAnalysisResult.website_scan_id == website_id)
        )
        if analysis is None:
            raise AnalysisNotPerformedError
        signals = _signals(analysis.signals)
        intelligence = analysis.intelligence_results or {}
        page = (
            WebsitePageEvidence.model_validate(analysis.page_evidence)
            if isinstance(analysis.page_evidence, dict)
            else None
        )
        return WebsiteReportSnapshot(
            website_id=str(scan.id),
            generated_at=_iso(datetime.now(UTC)) or "",
            url=str(scan.url),
            host=str(scan.host),
            scheme=str(scan.scheme),
            received_at=_iso(scan.received_at),
            analyst_verdict=scan.analyst_verdict,
            analyst_verdict_at=_iso(scan.analyst_verdict_at),
            score=int(analysis.score),
            risk_band=str(analysis.risk_band),
            combined_score=int(
                analysis.combined_score if analysis.combined_score is not None else analysis.score
            ),
            combined_band=str(analysis.combined_band or analysis.risk_band),
            combined_override=analysis.combined_override,
            coverage="both" if analysis.ai_status == "available" else "deterministic_only",
            ai_status=str(analysis.ai_status or "disabled"),
            ai_reason=analysis.ai_reason,
            ai_score=analysis.ai_score,
            ai_findings=_ai_findings(analysis.ai_findings),
            ai_policy_version=analysis.ai_policy_version,
            ai_engine_version=analysis.ai_engine_version,
            engine_version=str(analysis.engine_version),
            created_at=_iso(analysis.created_at) or "",
            signals=signals,
            missing_evidence=_missing(build_missing_evidence(signals)),
            intelligence=WebsiteIntelligence(
                domains=_reputations(intelligence.get("domains")),
                urls=_reputations(intelligence.get("urls")),
                vt_urls=_vt_hashes(intelligence.get("vt_urls")),
                registrations=_registrations(intelligence.get("registrations")),
                dns=_dns(intelligence.get("dns")),
                missing=_missing(intelligence.get("missing")),
            ),
            page_evidence=page,
            narrative=analysis.narrative,
            narrative_status=str(analysis.narrative_status or "disabled"),
            narrative_reason=analysis.narrative_reason,
        )


def _page_decorator(snapshot: WebsiteReportSnapshot):
    def decorate(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(_MUTED)
        canvas.drawString(
            FOOTER_MARGIN, A4[1] - 12 * mm, "PHISHGUARD · Website Investigation Report"
        )
        canvas.drawRightString(
            A4[0] - FOOTER_MARGIN, A4[1] - 12 * mm, f"Scan {snapshot.website_id.split('-')[0]}"
        )
        canvas.setStrokeColor(_LINE)
        canvas.line(FOOTER_MARGIN, A4[1] - 14 * mm, A4[0] - FOOTER_MARGIN, A4[1] - 14 * mm)
        canvas.line(FOOTER_MARGIN, FOOTER_LINE_Y, A4[0] - FOOTER_MARGIN, FOOTER_LINE_Y)
        canvas.drawString(FOOTER_MARGIN, FOOTER_TEXT_Y, "Internal · local use only")
        timestamp, size = _fit_footer_text(
            canvas, f"Generated {snapshot.generated_at}", A4[0] - 2 * FOOTER_MARGIN - 45 * mm
        )
        canvas.setFont("Helvetica", size)
        canvas.drawRightString(A4[0] - FOOTER_MARGIN, FOOTER_TEXT_Y, timestamp)
        canvas.restoreState()

    return decorate


def render_website_report_pdf(snapshot: WebsiteReportSnapshot) -> bytes:
    """Render a validated website snapshot into static PDF bytes."""
    from io import BytesIO

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title="PHISHGUARD Website Investigation Report",
        author="PHISHGUARD",
        subject=f"Website scan report for UUID {snapshot.website_id}",
        creator="PHISHGUARD local investigation service",
        producer="PHISHGUARD ReportLab renderer",
        lang="en",
        displayDocTitle=True,
        hideToolbar=True,
        hideMenubar=True,
        hideWindowUI=True,
        fitWindow=True,
        centerWindow=True,
        printScaling="None",
    )
    story: list[Any] = []
    evaluated = [signal for signal in snapshot.signals if signal.evaluated]
    positive = [signal for signal in evaluated if signal.contribution > 0]

    story.extend(
        [
            Paragraph("PHISHGUARD", TITLE),
            Paragraph("Website Investigation Report", SUBTITLE),
            Spacer(1, 4 * mm),
        ]
    )
    story.append(
        _kv_table(
            [
                ("Scan UUID", snapshot.website_id),
                ("URL (defanged display)", _defang(snapshot.url)),
                ("Host", snapshot.host),
                ("Received at", snapshot.received_at),
                ("Risk score", f"{snapshot.score} / 100"),
                ("Risk band", f"{snapshot.risk_band} risk band"),
                (
                    "Combined risk score",
                    f"{snapshot.combined_score} / 100 ({snapshot.combined_band} risk band)",
                ),
                ("AI engine", _ai_summary(snapshot)),
                (
                    "Analyst verdict",
                    analyst_verdict_label(snapshot.analyst_verdict)
                    + (" (human decision)" if snapshot.analyst_verdict else ""),
                ),
                ("Engine version", snapshot.engine_version),
                ("Narrative status", snapshot.narrative_status),
            ]
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(
        _p(
            "Risk band is an automated score range, not a phishing verdict. The URL "
            "was analysed as data; the page was fetched only when the fetch switch is on "
            "and always with public-address, no-redirect-script and bounded-body rules.",
            NOTE,
        )
    )
    story.append(Spacer(1, 4 * mm))

    story.extend(_heading("Executive Summary"))
    story.append(
        _p(
            f"The deterministic engine produced score {snapshot.score} / 100 "
            f"({snapshot.risk_band}). {len(evaluated)} signal(s) were evaluated; "
            f"{len(positive)} contributed points."
        )
    )
    story.append(
        _grid_table(
            ["Finding", "Severity", "Status", "Contribution"],
            [
                [s.id, s.severity, signal_status(s)[0], signal_status(s)[1]]
                for s in snapshot.signals
            ],
            [65 * mm, 30 * mm, 30 * mm, 45 * mm],
        )
    )
    story.append(Spacer(1, 2 * mm))
    story.append(_p(f"Analyst summary: {_narrative_text(snapshot)}", NOTE))

    story.extend(_heading("1. URL and Page Evidence"))
    page = snapshot.page_evidence
    story.append(
        _kv_table(
            [
                ("URL (text only)", snapshot.url),
                ("Scheme", snapshot.scheme),
                ("Host", snapshot.host),
                ("Page fetched", page.fetched if page else None),
                ("Page error gap", page.error if page else "not fetched"),
                ("Page title", page.title if page else None),
                ("Final URL", _defang(page.final_url) if page and page.final_url else None),
                ("HTTP status", page.status_code if page else None),
                ("Content type", page.content_type if page else None),
                ("Redirect count", page.redirect_count if page else None),
                ("Forms on page", page.form_count if page else None),
                ("Password field present", page.has_password_field if page else None),
                ("Password form uses GET", page.has_password_get_form if page else None),
                ("Hidden form fields", page.hidden_field_count if page else None),
                ("Meta refresh", page.meta_refresh if page else None),
                ("Script count", page.script_count if page else None),
                ("External scripts", page.external_script_count if page else None),
                ("Frames", page.iframe_count if page else None),
                ("External frames", page.external_iframe_count if page else None),
                ("Hidden authentication form", page.hidden_auth_form if page else None),
                (
                    "Password / email / username fields",
                    f"{page.password_field_count} / {page.email_field_count} / "
                    f"{page.username_field_count}"
                    if page
                    else None,
                ),
                (
                    "Hidden / off-screen / tiny elements",
                    f"{page.hidden_element_count} / {page.offscreen_element_count} / "
                    f"{page.tiny_element_count}"
                    if page
                    else None,
                ),
                (
                    "Inline scripts / external stylesheets",
                    f"{page.inline_script_count} / {page.external_css_count}" if page else None,
                ),
                ("Script encoding indicators", page.js_obfuscation_count if page else None),
                (
                    "Script credential-collection pattern",
                    page.js_credential_collection if page else None,
                ),
                (
                    "Images (external)",
                    f"{page.image_count} ({page.external_image_count})" if page else None,
                ),
                ("CSS overlay rules", page.css_overlay_rule_count if page else None),
                (
                    "Image analysis status",
                    (page.visual_analysis or {}).get("status") if page else None,
                ),
                (
                    "Images evaluated / selected",
                    _visual_count_text(page, "evaluated", "selected") if page else None,
                ),
                (
                    "Images with OCR unavailable",
                    _visual_count_text(page, "ocr_unavailable") if page else None,
                ),
                (
                    "External resources inspected",
                    (
                        f"{(page.resource_analysis or {}).get('scripts_fetched', 0)} script(s), "
                        f"{
                            (page.resource_analysis or {}).get('stylesheets_fetched', 0)
                        } stylesheet(s)"
                        if page
                        else None
                    ),
                ),
                ("TLS issuer", page.tls_issuer if page and page.tls_issuer else None),
                (
                    "TLS certificate age (days)",
                    page.tls_cert_age_days if page else None,
                ),
                (
                    "TLS host name mismatch",
                    page.tls_hostname_mismatch if page else None,
                ),
                (
                    "Form actions (declared, not tested)",
                    ", ".join(page.form_actions) if page and page.form_actions else None,
                ),
                (
                    "Script form destination clues (not tested)",
                    ", ".join(_defang(url) for url in page.script_form_destinations[:10])
                    if page and page.script_form_destinations
                    else None,
                ),
                (
                    "Script submit URL clues (not tested)",
                    ", ".join(_defang(url) for url in page.script_submit_urls[:10])
                    if page and page.script_submit_urls
                    else None,
                ),
            ]
        )
    )
    if snapshot.page_evidence and snapshot.page_evidence.text_excerpt:
        story.append(Spacer(1, 2 * mm))
        story.append(_p(f"Page text excerpt: {snapshot.page_evidence.text_excerpt}", NOTE))
    visual_images = _visual_images(snapshot.page_evidence)
    if visual_images:
        story.append(Spacer(1, 2 * mm))
        story.append(Paragraph("Image intelligence (OCR text is untrusted data)", BODY))
        visual_rows: list[list[object]] = []
        for item in visual_images[:12]:
            brands = ", ".join(
                str(brand.get("display_name") or brand.get("name") or "")
                for brand in (item.get("brands") or [])[:4]
                if isinstance(brand, dict)
            )
            similarity = ""
            data = item.get("visual_similarity")
            if isinstance(data, dict) and data:
                similarity = f"{data.get('brand', '')} {data.get('score', '')}" + (
                    " (matched)" if data.get("matched") else " (not matched)"
                )
            visual_rows.append(
                [
                    item.get("image_reference") or "",
                    item.get("status") or "",
                    ", ".join(str(value) for value in (item.get("ocr_categories") or [])[:5]),
                    _visual_layout_summary(item),
                    brands,
                    similarity,
                    str(item.get("ocr_text") or "")[:200],
                ]
            )
        story.append(
            _grid_table(
                [
                    "Image",
                    "Status",
                    "OCR categories",
                    "Layout / typography",
                    "Brands",
                    "Similarity",
                    "OCR text (untrusted)",
                ],
                visual_rows,
                [15 * mm, 15 * mm, 21 * mm, 31 * mm, 25 * mm, 24 * mm, 37 * mm],
            )
        )
        story.append(
            _p(
                "OCR text is untrusted page content. A logo or similarity score is supporting "
                "evidence, not proof of brand ownership. No image was rendered in a browser "
                "and no script was executed.",
                NOTE,
            )
        )

    story.extend(_heading("2. Threat Intelligence"))
    for title, entries in (
        ("Domain indicators", snapshot.intelligence.domains),
        ("URL indicators", snapshot.intelligence.urls),
    ):
        story.append(Paragraph(title, BODY))
        story.append(
            _grid_table(
                ["Indicator", "Provider", "Reputation", "Pulses"],
                [
                    [key, entry.provider, entry.reputation, entry.pulse_count]
                    for key, entry in entries.items()
                ],
                [60 * mm, 30 * mm, 40 * mm, 40 * mm],
            )
        )
        story.append(Spacer(1, 2 * mm))
    if snapshot.intelligence.vt_urls:
        story.append(Paragraph("URL consensus (VirusTotal)", BODY))
        story.append(
            _grid_table(
                ["URL", "Provider", "Flagged", "Engines", "First submitted", "Label"],
                [
                    [
                        _defang(key),
                        entry.provider,
                        ("No record of this URL" if entry.found is False else entry.malicious),
                        entry.engines_total if entry.found is not False else None,
                        (entry.first_submission_at or "Not available")[:10],
                        entry.suggested_threat_label,
                    ]
                    for key, entry in snapshot.intelligence.vt_urls.items()
                ],
                [46 * mm, 22 * mm, 22 * mm, 16 * mm, 24 * mm, 40 * mm],
            )
        )
        story.append(Spacer(1, 2 * mm))
    if snapshot.intelligence.registrations:
        story.append(Paragraph("Domain registration", BODY))
        story.append(
            _grid_table(
                ["Domain", "Registered", "Age (days)", "Registrar", "Registrant"],
                [
                    [
                        key,
                        entry.registered_at,
                        entry.age_days,
                        entry.registrar,
                        entry.registrant or "not published",
                    ]
                    for key, entry in snapshot.intelligence.registrations.items()
                ],
                [36 * mm, 30 * mm, 20 * mm, 42 * mm, 42 * mm],
            )
        )
        story.append(Spacer(1, 2 * mm))
    if snapshot.intelligence.dns:
        story.append(Paragraph("DNS existence", BODY))
        story.append(
            _grid_table(
                ["Host", "Provider", "Exists"],
                [
                    [key, entry.provider, entry.exists]
                    for key, entry in snapshot.intelligence.dns.items()
                ],
                [80 * mm, 40 * mm, 50 * mm],
            )
        )
        story.append(Spacer(1, 2 * mm))
    story.append(Paragraph("Lookup status", BODY))
    story.append(
        _grid_table(
            ["Target", "Reason", "Code"],
            [[item.target, item.reason, item.reason] for item in snapshot.intelligence.missing],
            [80 * mm, 50 * mm, 40 * mm],
        )
    )
    story.append(
        _p(
            "Zero pulses or a missing record is not proof of benign status. Provider "
            "failures are never converted into malicious findings.",
            NOTE,
        )
    )

    story.extend(_heading("3. AI Findings"))
    story.append(
        _grid_table(
            ["Finding", "Category", "Points", "Explanation"],
            [
                [item.id, item.category, item.points, item.reason or item.detail]
                for item in snapshot.ai_findings
            ],
            [45 * mm, 30 * mm, 18 * mm, 77 * mm],
        )
    )

    story.extend(_heading("4. Detection Findings"))
    story.append(
        _grid_table(
            ["Signal", "Severity", "Status", "Contribution", "Explanation"],
            [
                [s.id, s.severity, signal_status(s)[0], signal_status(s)[1], s.reason]
                for s in snapshot.signals
            ],
            [34 * mm, 20 * mm, 22 * mm, 26 * mm, 68 * mm],
        )
    )

    story.extend(_heading("5. Limitations"))
    story.append(
        _p(
            "This is automated analysis, not a human analyst conclusion. No definitive "
            "phishing verdict is issued. Missing or unverifiable evidence is not a clean "
            "result. The page was parsed as text only: no script ran and no raw page "
            "bytes are stored in this report."
        )
    )
    if snapshot.page_evidence and not snapshot.page_evidence.fetched:
        story.append(
            _p(
                "Page content was not available for this scan "
                f"({snapshot.page_evidence.error or 'no page evidence'}). Page signals "
                "were not evaluated.",
                NOTE,
            )
        )

    story.append(Spacer(1, 4 * mm))
    story.append(_p(f"Generated at {snapshot.generated_at} by the local PHISHGUARD service.", NOTE))

    doc.build(
        story,
        onFirstPage=_page_decorator(snapshot),
        onLaterPages=_page_decorator(snapshot),
        canvasmaker=NumberedCanvas,
    )
    return buffer.getvalue()


__all__ = [
    "WebsiteIntelligence",
    "WebsitePageEvidence",
    "WebsiteReportSnapshot",
    "assemble_website_report_snapshot",
    "render_website_report_pdf",
]
