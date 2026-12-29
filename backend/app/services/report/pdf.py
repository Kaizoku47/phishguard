"""Static, self-contained PDF rendering for a validated report snapshot.

No client content is accepted here. All values come from
``ReportExportSnapshot``. Untrusted strings are escaped before reaching
ReportLab markup; no external images, fonts, stylesheets or URLs are loaded.
"""

from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.services.analysis.reasons import explain, reason_text
from app.services.report.snapshot import ReportExportSnapshot

FONT_SANS = "Helvetica"
FONT_MONO = "Courier"


def _register_local_font(name: str, path: str) -> bool:
    try:
        pdfmetrics.registerFont(TTFont(name, path))
    except Exception:  # pragma: no cover - system font availability varies
        return False
    return True


for _name, _path in (
    ("PHGSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ("PHGMono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
):
    if not _register_local_font(_name, _path):
        continue
    if _name == "PHGSans":
        FONT_SANS = _name
    else:
        FONT_MONO = _name

NA = "Not available"


def signal_status(signal: object) -> tuple[str, str]:
    """Status and points label for one finding, shared by both PDF tables.

    ``evaluated`` alone does not separate a neutral pass from a failed
    authentication method that the 30-point cap reduced to zero: both are
    evaluated with contribution 0. The zero-weight marker keeps severity
    ``none`` while a capped failure keeps high/medium, so severity separates
    them without reading the free-text reason. Mirrored by ``signalStatus`` in
    the web report; keep the two wordings in step.
    """
    evaluated = bool(getattr(signal, "evaluated", False))
    contribution = int(getattr(signal, "contribution", 0) or 0)
    severity = getattr(signal, "severity", "none")
    if not evaluated:
        return ("Not checked — evidence missing", "0 points — not checked")
    if contribution > 0:
        return ("Counted in the score", f"{contribution} points")
    if contribution < 0:
        return ("Checked — benign", f"{contribution} points")
    if severity == "none":
        return ("Checked — neutral", "0 points")
    return ("Checked — cap reached", "0 points")


ANALYST_VERDICT_LABELS = {
    "malicious": "Malicious",
    "safe": "Safe",
    "needs_review": "Needs review",
}


def analyst_verdict_label(value: str | None) -> str:
    """Human state for the analyst verdict. Mirrored by ``analystVerdictLabel``."""
    if value is None:
        return "Not set"
    return ANALYST_VERDICT_LABELS.get(value, "Not set")


NARRATIVE_FALLBACK = (
    "AI-generated narrative is currently unavailable. The deterministic "
    "investigation results are still available."
)

_ACCENT = colors.HexColor("#0E7490")
_DARK_NAVY = colors.HexColor("#0B1F33")
_TEXT = colors.HexColor("#111827")
_MUTED = colors.HexColor("#4B5563")
_LINE = colors.HexColor("#D1D5DB")
_ALT = colors.HexColor("#F3F4F6")

_styles = getSampleStyleSheet()
TITLE = ParagraphStyle(
    "PHGTitle",
    parent=_styles["Title"],
    fontName=FONT_SANS,
    fontSize=20,
    leading=24,
    textColor=_TEXT,
    spaceAfter=6,
)
SUBTITLE = ParagraphStyle(
    "PHGSubtitle",
    parent=_styles["Normal"],
    fontName=FONT_SANS,
    fontSize=10,
    leading=14,
    textColor=_MUTED,
    spaceAfter=10,
)
HEADING = ParagraphStyle(
    "PHGHeading",
    parent=_styles["Heading2"],
    fontName=FONT_SANS,
    fontSize=13,
    leading=16,
    textColor=_DARK_NAVY,
    spaceBefore=10,
    spaceAfter=5,
    keepWithNext=1,
)
BODY = ParagraphStyle(
    "PHGBody",
    parent=_styles["BodyText"],
    fontName=FONT_SANS,
    fontSize=9,
    leading=12.5,
    textColor=_TEXT,
    alignment=TA_LEFT,
    splitLongWords=1,
    wordWrap="CJK",
    spaceAfter=4,
)
NOTE = ParagraphStyle(
    "PHGNote",
    parent=BODY,
    fontSize=8,
    leading=10.5,
    textColor=_MUTED,
)
CELL = ParagraphStyle(
    "PHGCell",
    parent=BODY,
    fontSize=8,
    leading=10.5,
    spaceAfter=0,
)
CODE = ParagraphStyle(
    "PHGCode",
    parent=CELL,
    fontName=FONT_MONO,
    fontSize=7.3,
    leading=9.5,
)
CELL_HEAD = ParagraphStyle(
    "PHGCellHead",
    parent=CELL,
    fontName=FONT_SANS,
    textColor=colors.white,
)


def _p(value: object, style: ParagraphStyle = BODY) -> Paragraph:
    """Render any untrusted value as escaped plain text, never markup."""
    text = NA if value is None or value == "" else str(value)
    return Paragraph(escape(text).replace("\n", "<br/>"), style)


def _defang(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def _kv_table(rows: list[tuple[str, object]], width: float = 170 * mm) -> Table:
    data = [[_p(label, CELL_HEAD), _p(value, CELL)] for label, value in rows]
    table = Table(data, colWidths=[42 * mm, width - 42 * mm], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), _DARK_NAVY),
                ("ROWBACKGROUNDS", (1, 0), (1, -1), [colors.white, _ALT]),
                ("GRID", (0, 0), (-1, -1), 0.4, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _grid_table(headers: list[str], rows: list[list[object]], widths: list[float]) -> Table:
    data = [[_p(header, CELL_HEAD) for header in headers]]
    data.extend([_p(cell, CELL) for cell in row] for row in rows)
    if len(data) == 1:
        data.append([_p(NA, CELL)] + [_p("", CELL) for _ in headers[1:]])
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _DARK_NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ALT]),
                ("GRID", (0, 0), (-1, -1), 0.4, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _heading(title: str) -> list:
    return [
        Paragraph(title, HEADING),
        HRFlowable(width="100%", thickness=0.6, color=_LINE, spaceAfter=4),
    ]


def _integrity_label(snapshot: ReportExportSnapshot) -> str:
    integrity = snapshot.integrity
    if not integrity.evidence_present:
        return "Verification unavailable — evidence file not present"
    if integrity.verified is True:
        return "Verified"
    if integrity.verified is False:
        return "Verification failed"
    return "Not verified"


def _narrative_text(snapshot: ReportExportSnapshot) -> str:
    analysis = snapshot.analysis
    if analysis.narrative_status == "available" and analysis.narrative:
        return analysis.narrative
    if analysis.narrative_status in {"unavailable", "failed"}:
        if analysis.narrative_reason:
            return f"{NARRATIVE_FALLBACK}\n\n{reason_text(analysis.narrative_reason)}"
        return NARRATIVE_FALLBACK
    if analysis.narrative_status == "disabled":
        return "AI-generated narrative is disabled for this deployment."
    return "No supplementary narrative was returned."


def _provider_state(reason: str) -> str:
    """Short, plain-language state. The raw code stays in its own column."""
    return explain(reason).label


def _short_uuid(value: str) -> str:
    return value.split("-")[0]


# Fixed footer grid. `FOOTER_PAGE_Y` is reserved for the separately drawn
# `Page X of Y` line; timestamp never shares that baseline or cell.
FOOTER_MARGIN = 18 * mm
FOOTER_LINE_Y = 16 * mm
FOOTER_TEXT_Y = 11 * mm
FOOTER_PAGE_Y = 6 * mm
FOOTER_LEFT_WIDTH = 45 * mm
FOOTER_FONT_SIZE = 7.5
FOOTER_MIN_FONT_SIZE = 6.0
FOOTER_BOTTOM_MARGIN = 18 * mm


def _fit_footer_text(
    canvas: canvas.Canvas,
    text: str,
    max_width: float,
    font_name: str = FONT_SANS,
    font_size: float = FOOTER_FONT_SIZE,
    min_font_size: float = FOOTER_MIN_FONT_SIZE,
) -> tuple[str, float]:
    """Fit footer text inside a reserved cell; shrink then ellipsize safely."""
    value = text or NA
    size = font_size
    while size > min_font_size and canvas.stringWidth(value, font_name, size) > max_width:
        size -= 0.25
    if canvas.stringWidth(value, font_name, size) <= max_width:
        return value, size
    suffix = "…"
    trimmed = value
    while trimmed and canvas.stringWidth(trimmed + suffix, font_name, min_font_size) > max_width:
        trimmed = trimmed[:-1]
    return (trimmed + suffix if trimmed else NA), min_font_size


def _regions_overlap(a: dict[str, float], b: dict[str, float]) -> bool:
    return a["x0"] < b["x1"] and b["x0"] < a["x1"] and a["y0"] < b["y1"] and b["y0"] < a["y1"]


def _footer_regions(page_width: float) -> list[dict[str, float]]:
    """Non-overlapping bounding regions for footer tests and documentation."""
    timestamp_x = FOOTER_MARGIN + FOOTER_LEFT_WIDTH
    timestamp_w = max(1.0, page_width - FOOTER_MARGIN - timestamp_x)
    return [
        {
            "name": "left",
            "x0": FOOTER_MARGIN,
            "x1": timestamp_x,
            "y0": FOOTER_TEXT_Y - mm,
            "y1": FOOTER_LINE_Y,
        },
        {
            "name": "timestamp",
            "x0": timestamp_x,
            "x1": timestamp_x + timestamp_w,
            "y0": FOOTER_TEXT_Y - mm,
            "y1": FOOTER_LINE_Y,
        },
        {
            "name": "page_number",
            "x0": timestamp_x,
            "x1": timestamp_x + timestamp_w,
            "y0": 0.0,
            "y1": FOOTER_PAGE_Y + mm,
        },
    ]


def _page_decorator(snapshot: ReportExportSnapshot):
    def decorate(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont(FONT_SANS, FOOTER_FONT_SIZE)
        canvas.setFillColor(_MUTED)
        canvas.drawString(
            FOOTER_MARGIN, A4[1] - 12 * mm, "PHISHGUARD · Digital Investigation Report"
        )
        canvas.drawRightString(
            A4[0] - FOOTER_MARGIN, A4[1] - 12 * mm, f"Evidence {_short_uuid(snapshot.email_id)}"
        )
        canvas.setStrokeColor(_LINE)
        canvas.line(FOOTER_MARGIN, A4[1] - 14 * mm, A4[0] - FOOTER_MARGIN, A4[1] - 14 * mm)
        canvas.line(FOOTER_MARGIN, FOOTER_LINE_Y, A4[0] - FOOTER_MARGIN, FOOTER_LINE_Y)

        # Footer grid: left cell | reserved timestamp cell | page-number line.
        canvas.setFont(FONT_SANS, FOOTER_FONT_SIZE)
        canvas.drawString(FOOTER_MARGIN, FOOTER_TEXT_Y, "Internal · local use only")
        timestamp_area_x = FOOTER_MARGIN + FOOTER_LEFT_WIDTH
        timestamp_area_w = max(1.0, A4[0] - FOOTER_MARGIN - timestamp_area_x)
        timestamp, timestamp_size = _fit_footer_text(
            canvas,
            f"Generated {snapshot.generated_at}",
            timestamp_area_w,
        )
        canvas.setFont(FONT_SANS, timestamp_size)
        canvas.drawRightString(A4[0] - FOOTER_MARGIN, FOOTER_TEXT_Y, timestamp)
        canvas.restoreState()

    return decorate


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas that stamps `Page X of Y` after all pages are known."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict] = []

    def showPage(self) -> None:  # noqa: N802 - ReportLab hook
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        page_count = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(page_count)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def _draw_page_number(self, page_count: int) -> None:
        self.saveState()
        self.setFont(FONT_SANS, 7.5)
        self.setFillColor(_MUTED)
        self.drawRightString(
            A4[0] - FOOTER_MARGIN,
            FOOTER_PAGE_Y,
            f"Page {self._pageNumber} of {page_count}",
        )
        self.restoreState()


def _ai_engine_summary(analysis: object) -> str:
    """One line that names the AI state without presenting it as a verdict."""
    status = str(getattr(analysis, "ai_status", "disabled"))
    if status == "available":
        score = getattr(analysis, "ai_score", None) or 0
        return (
            f"available, {score} AI point(s), policy "
            f"{getattr(analysis, 'ai_policy_version', None) or NA}"
        )
    reason = getattr(analysis, "ai_reason", None)
    return status + (f" ({reason})" if reason else "")


def render_report_pdf(snapshot: ReportExportSnapshot) -> bytes:
    """Render a validated snapshot into static PDF bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=FOOTER_BOTTOM_MARGIN,
        title="PHISHGUARD Digital Investigation Report",
        author="PHISHGUARD",
        subject=f"Investigation report for evidence UUID {snapshot.email_id}",
        creator="PHISHGUARD local investigation service",
        producer="PHISHGUARD ReportLab renderer",
        keywords="phishguard,investigation,sha256,integrity",
        displayDocTitle=True,
        hideToolbar=True,
        hideMenubar=True,
        hideWindowUI=True,
        fitWindow=True,
        centerWindow=True,
        printScaling="None",
        lang="en",
    )
    story: list = []

    story.extend(
        [
            Paragraph("PHISHGUARD", TITLE),
            Paragraph("Digital Investigation Report", SUBTITLE),
            Spacer(1, 4 * mm),
        ]
    )
    story.append(
        _kv_table(
            [
                ("Evidence UUID", snapshot.email_id),
                ("Investigation timestamp", snapshot.analysis.created_at),
                ("Report generation", snapshot.generated_at),
                ("Email subject", snapshot.metadata.subject),
                ("Sender", snapshot.metadata.from_address),
                ("Risk score", f"{snapshot.analysis.score} / 100"),
                ("Risk band", f"{snapshot.analysis.risk_band} risk band"),
                (
                    "Combined risk score",
                    f"{snapshot.analysis.combined_score or snapshot.analysis.score} / 100 "
                    f"({snapshot.analysis.combined_band or snapshot.analysis.risk_band} "
                    "risk band)",
                ),
                ("AI engine", _ai_engine_summary(snapshot.analysis)),
                (
                    "Analyst verdict",
                    analyst_verdict_label(snapshot.evidence.analyst_verdict)
                    + (" (human decision)" if snapshot.evidence.analyst_verdict else ""),
                ),
                ("Evidence SHA-256", snapshot.evidence.sha256 or NA),
                ("Integrity verification", _integrity_label(snapshot)),
            ]
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(
        _p(
            "Risk band is an automated score range, not a phishing verdict or "
            "malware detection. A stored digest does not prove authenticity or harmlessness."
        )
    )
    story.append(PageBreak())

    story.extend(_heading("Executive Summary"))
    evaluated = [s for s in snapshot.analysis.signals if s.evaluated]
    positive = [s for s in evaluated if s.contribution > 0]
    story.append(
        _p(
            f"The deterministic engine produced score {snapshot.analysis.score} / 100 "
            f"({snapshot.analysis.risk_band}). {len(evaluated)} signal(s) were evaluated; "
            f"{len(positive)} contributed points."
        )
    )
    story.append(
        _grid_table(
            ["Finding", "Severity", "Status", "Contribution"],
            [
                [
                    s.id,
                    s.severity,
                    signal_status(s)[0],
                    signal_status(s)[1],
                ]
                for s in snapshot.analysis.signals
            ],
            [65 * mm, 30 * mm, 30 * mm, 45 * mm],
        )
    )
    story.append(Spacer(1, 2 * mm))
    story.append(_p(f"Analyst summary: {_narrative_text(snapshot)}", NOTE))

    story.extend(_heading("1. Investigation Overview"))
    story.append(
        _kv_table(
            [
                ("Evidence status", snapshot.evidence.status),
                ("Received at", snapshot.evidence.received_at),
                ("Size (bytes)", snapshot.evidence.size_bytes),
                ("Parser version", snapshot.evidence.parser_version),
                ("Defect count", snapshot.evidence.defect_count),
                ("Failure reason", snapshot.evidence.failure_reason),
                ("Engine version", snapshot.analysis.engine_version),
                ("Narrative status", snapshot.analysis.narrative_status),
            ]
        )
    )

    story.append(PageBreak())
    story.extend(_heading("2. Email Metadata & Header Analysis"))
    headers = snapshot.metadata.headers
    story.append(
        _kv_table(
            [
                ("From", snapshot.metadata.from_address),
                ("Display name", snapshot.metadata.from_display_name),
                ("To", ", ".join(snapshot.metadata.to_addresses) or NA),
                ("Cc", ", ".join(snapshot.metadata.cc_addresses) or NA),
                ("Reply-To", ", ".join(snapshot.metadata.reply_to_addresses) or NA),
                ("Subject", snapshot.metadata.subject),
                ("Date header", snapshot.metadata.date_header),
                ("Parsed date", snapshot.metadata.date_parsed),
                ("Message-ID", snapshot.metadata.message_id),
                ("Return-Path", ", ".join(headers.get("return-path", [])) or "Header not present"),
                ("Received", ", ".join(headers.get("received", [])) or "Header not present"),
                (
                    "Authentication-Results",
                    ", ".join(headers.get("authentication-results", [])) or "Header not present",
                ),
                ("Multipart", snapshot.metadata.multipart),
                ("MIME parts", snapshot.metadata.part_count),
                ("Maximum depth", snapshot.metadata.max_depth),
                ("Body charset", snapshot.metadata.body_charset),
                ("Defect types", ", ".join(snapshot.metadata.defect_types) or NA),
            ]
        )
    )
    # Only warn when authentication was genuinely not checked. A mailbox
    # delivery carries the receiving server's verdict, and the PDF must not
    # contradict the signal it just printed.
    auth_checked = any(
        s.evaluated and s.id in {"auth_results_verified", "dmarc_fail", "spf_fail", "dkim_fail"}
        for s in snapshot.analysis.signals
    )
    if not auth_checked:
        story.append(
            _p(
                "Header values are sender-controlled. This message did not arrive through "
                "a mailbox PHISHGUARD authenticated to, so SPF, DKIM and DMARC could not "
                "be checked. Absent results are not passes.",
                NOTE,
            )
        )

    story.extend(_heading("3. Sender & Domain Analysis"))
    story.append(
        _kv_table(
            [
                ("Sender address", snapshot.metadata.from_address),
                ("Sender display name", snapshot.metadata.from_display_name),
                (
                    "Reply-To addresses",
                    ", ".join(snapshot.metadata.reply_to_addresses) or "Header not present",
                ),
                (
                    "Domain reputation",
                    ", ".join(
                        (
                            f"{key}: provider={entry.provider or NA}, "
                            f"reputation={entry.reputation}, pulses={entry.pulse_count}"
                        )
                        for key, entry in snapshot.analysis.intelligence.domains.items()
                    )
                    or "No matching result returned",
                ),
                (
                    "Authentication outcome",
                    "Verified against the receiving server's record"
                    if auth_checked
                    else "Not checked — sender-controlled header not evaluated",
                ),
                (
                    "Domain registration",
                    ", ".join(
                        (
                            f"{key}: registered={entry.registered_at or NA}, "
                            f"age={entry.age_days}d, registrar={entry.registrar or NA}, "
                            f"registrant={entry.registrant or 'not published'}"
                        )
                        for key, entry in (snapshot.analysis.intelligence.registrations.items())
                    )
                    or "No registration record returned",
                ),
                (
                    "Mail exchanger",
                    ", ".join(
                        ", ".join(entry.mail_exchangers or []) or "No mail exchanger record"
                        for entry in snapshot.analysis.intelligence.dns.values()
                    )
                    or "No DNS result returned",
                ),
                (
                    "Mail host location",
                    ", ".join(
                        (
                            f"{entry.ip or NA}: "
                            + (
                                ", ".join(
                                    part
                                    for part in (
                                        entry.city,
                                        entry.country_name or entry.country_code,
                                        entry.network,
                                    )
                                    if part
                                )
                                or NA
                            )
                        )
                        for entry in snapshot.analysis.intelligence.geo.values()
                    )
                    or "No location result returned",
                ),
            ]
        )
    )
    story.append(
        _p(
            "Registration data comes from the registry's RDAP service, the HTTPS "
            "replacement for WHOIS; the sender domain's mail exchanger, reverse record "
            "and mail host location are checked. Port-43 WHOIS, message routing and the "
            "real sending host are not.",
            NOTE,
        )
    )

    story.extend(_heading("4. URL Analysis"))
    story.append(
        _grid_table(
            ["Original URL", "Display form", "Host", "Reputation"],
            [
                [
                    link.get("url") or NA,
                    _defang(str(link.get("url") or NA)),
                    link.get("host") or NA,
                    (
                        (
                            f"provider={entry.provider or NA}, "
                            f"reputation={entry.reputation}, pulses={entry.pulse_count}"
                        )
                        if (
                            entry := snapshot.analysis.intelligence.domains.get(
                                str(link.get("host"))
                            )
                        )
                        else "No matching result — not evaluated for safety"
                    ),
                ]
                for link in snapshot.metadata.links
            ],
            [55 * mm, 55 * mm, 30 * mm, 30 * mm],
        )
    )
    story.append(
        _p(
            "URLs are rendered as text. This export does not visit, resolve, or fetch them. "
            "No normalized-URL field is available from the API.",
            NOTE,
        )
    )

    story.append(PageBreak())
    story.extend(_heading("5. Attachment Analysis"))
    story.append(
        _grid_table(
            ["Part", "Filename", "Declared", "Detected", "Size", "SHA-256", "Decoded"],
            [
                [
                    item.part_index,
                    item.filename,
                    item.declared_content_type,
                    item.detected_content_type,
                    item.size_bytes,
                    item.sha256 or "Digest unavailable — decoding failed",
                    "Yes" if item.decode_ok else "No",
                ]
                for item in snapshot.attachments
            ],
            [10 * mm, 34 * mm, 28 * mm, 28 * mm, 18 * mm, 46 * mm, 16 * mm],
        )
    )
    story.append(
        _p(
            "Metadata inspection and digest lookup are not malware scanning. "
            "No attachment is opened, extracted or embedded in this PDF.",
            NOTE,
        )
    )

    story.extend(_heading("6. Threat Intelligence"))
    for title, entries in (
        ("Domain indicators", snapshot.analysis.intelligence.domains),
        ("Hash indicators", snapshot.analysis.intelligence.hashes),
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

    # VirusTotal consensus answers a different question from OTX pulses, so it
    # gets its own table. Counts only; a digest with no record says so.
    vt_entries = snapshot.analysis.intelligence.vt_hashes
    if vt_entries:
        story.append(Paragraph("Digest consensus (VirusTotal)", BODY))
        story.append(
            _grid_table(
                ["Digest", "Provider", "Flagged", "First submitted", "Submissions", "Label"],
                [
                    [
                        key,
                        entry.provider,
                        (
                            "No record of this digest"
                            if entry.found is False
                            else f"{entry.malicious or 0} of {entry.engines_total or 0} engines"
                        ),
                        (entry.first_submission_at or "Not available")[:10],
                        entry.times_submitted,
                        entry.suggested_threat_label,
                    ]
                    for key, entry in vt_entries.items()
                ],
                [40 * mm, 24 * mm, 34 * mm, 24 * mm, 18 * mm, 30 * mm],
            )
        )
        story.append(Spacer(1, 2 * mm))
        story.append(
            _p(
                "A VirusTotal lookup sends only the SHA-256 digest, never the file. "
                "A missing record, zero flagged engines or a provider failure is not a "
                "clean bill of health.",
                NOTE,
            )
        )

    story.append(Paragraph("Lookup status", BODY))
    story.append(
        _grid_table(
            ["Status", "Target", "What happened", "Code"],
            [
                [
                    _provider_state(item.reason),
                    item.target,
                    explain(item.reason).detail,
                    item.reason,
                ]
                for item in snapshot.analysis.intelligence.missing
            ],
            [30 * mm, 40 * mm, 70 * mm, 30 * mm],
        )
    )
    story.append(
        _p(
            "Zero pulse counts or null values are not proof of benign status. "
            "Provider failures are never converted into malicious findings.",
            NOTE,
        )
    )

    story.extend(_heading("7. Detection Findings"))
    story.append(
        _grid_table(
            ["Signal", "Severity", "Status", "Contribution", "Explanation"],
            [
                [
                    s.id,
                    s.severity,
                    signal_status(s)[0],
                    signal_status(s)[1],
                    s.reason,
                ]
                for s in snapshot.analysis.signals
            ],
            [34 * mm, 20 * mm, 22 * mm, 26 * mm, 68 * mm],
        )
    )
    story.append(
        _p(
            "All findings were recorded at the analysis time shown above. Category "
            "and rule identifier come from the deterministic engine; severity and "
            "point values are exactly what the backend recorded.",
            NOTE,
        )
    )

    story.append(PageBreak())
    story.extend(_heading("8. Evidence & Integrity"))
    story.append(
        _kv_table(
            [
                ("Evidence UUID", snapshot.evidence.email_id),
                ("Evidence SHA-256", snapshot.evidence.sha256 or NA),
                ("Integrity verification", _integrity_label(snapshot)),
                (
                    "Verification timestamp",
                    snapshot.integrity.verification_timestamp
                    or "Not available from the integrity endpoint",
                ),
                ("Evidence file present", "Yes" if snapshot.integrity.evidence_present else "No"),
                ("Original filename", "Not available from the report API"),
            ]
        )
    )
    story.append(
        _p(
            "A stored SHA-256 proves byte-level consistency only. It does not "
            "prove the email is authentic or harmless. Internal storage paths are never displayed.",
            NOTE,
        )
    )

    story.extend(_heading("9. Final Assessment & Analyst Recommendations"))
    story.append(
        _kv_table(
            [
                ("Risk score", f"{snapshot.analysis.score} / 100"),
                ("Risk band", snapshot.analysis.risk_band),
                (
                    "Combined risk score",
                    f"{snapshot.analysis.combined_score or snapshot.analysis.score} / 100"
                    f" ({snapshot.analysis.combined_band or snapshot.analysis.risk_band})",
                ),
                ("AI engine", _ai_engine_summary(snapshot.analysis)),
                (
                    "Analyst verdict",
                    analyst_verdict_label(snapshot.evidence.analyst_verdict)
                    + (" (human decision)" if snapshot.evidence.analyst_verdict else ""),
                ),
                ("Evaluated signals", len(evaluated)),
                ("URLs", len(snapshot.metadata.links)),
                ("Attachments", len(snapshot.attachments)),
                ("Provider lookup gaps", len(snapshot.analysis.intelligence.missing)),
            ]
        )
    )
    story.append(Spacer(1, 2 * mm))
    story.append(_p("Limitations", BODY))
    if snapshot.evidence.analyst_verdict is None:
        story.append(
            _p(
                "This is automated analysis, not a human analyst conclusion. No "
                "definitive phishing or malware verdict is issued. Missing or "
                "unverifiable evidence is not a clean result."
            )
        )
    else:
        story.append(
            _p(
                "The risk score and findings are automated analysis. The analyst "
                f"verdict ({analyst_verdict_label(snapshot.evidence.analyst_verdict).lower()}) "
                "is a recorded human decision. It is kept separate and does not "
                "change the score. Missing or unverifiable evidence is not a clean result."
            )
        )
    story.append(
        _p(
            "Recommended analyst actions: verify SPF/DKIM/DMARC at the real "
            "receiving gateway; review extracted URLs in an isolated environment; "
            "check attachment digests in an approved sandbox; correlate the "
            "evidence UUID and digest with internal incident records."
        )
    )

    story.append(Spacer(1, 4 * mm))
    story.append(
        KeepTogether(
            [
                _p("Report generation", BODY),
                _p(f"Generated at {snapshot.generated_at} by the local PHISHGUARD service.", NOTE),
                _p(
                    f"Engine {snapshot.analysis.engine_version} · "
                    f"Parser {snapshot.metadata.parser_version or NA}",
                    NOTE,
                ),
            ]
        )
    )

    doc.build(
        story,
        onFirstPage=_page_decorator(snapshot),
        onLaterPages=_page_decorator(snapshot),
        canvasmaker=NumberedCanvas,
    )
    return buffer.getvalue()
