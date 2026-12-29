"""Phase 5.1 tests for UUID-bound PDF export.

No PostgreSQL, no evidence writes and no mutation of investigation records.
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
from app.api.v1 import report_export as export_module
from app.core.config import Settings
from app.core.exceptions import AnalysisNotPerformedError, EvidenceStorageError, NotFoundError
from app.main import create_app
from app.services.report import snapshot as snapshot_module
from app.services.report.pdf import analyst_verdict_label, render_report_pdf, signal_status
from app.services.report.snapshot import (
    ExportAnalysis,
    ExportAttachment,
    ExportEvidence,
    ExportIntegrity,
    ExportIntelligence,
    ExportMetadata,
    ExportVtHash,
    ReportExportSnapshot,
    assemble_report_snapshot,
)
from fastapi.testclient import TestClient
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm

UUID_A = "5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3"
UUID_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


class FakeSession:
    """Session stub that fails loudly if export tries to mutate data."""

    async def __aenter__(self) -> FakeSession:
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False

    def commit(self) -> None:
        raise AssertionError("snapshot assembly must not commit")

    def rollback(self) -> None:
        raise AssertionError("snapshot assembly must not roll back")


class FakeFactory:
    def __init__(self, session: FakeSession) -> None:
        self.session = session

    def __call__(self) -> FakeSession:
        return self.session


def make_evidence(
    uuid: str, digest: str | None, status: str = "parsed", analyst_verdict: str | None = None
) -> SimpleNamespace:
    return SimpleNamespace(
        id=UUID(uuid),
        status=status,
        sha256=digest,
        size_bytes=856,
        received_at=datetime(2026, 12, 2, 3, 30, tzinfo=UTC),
        parser_version="phishguard-parser-2.3.3",
        defect_count=0,
        failure_reason=None,
        storage_id="aa/bb/never-exposed.eml",
        analyst_verdict=analyst_verdict,
        analyst_verdict_at=(
            datetime(2026, 12, 15, 8, 0, tzinfo=UTC) if analyst_verdict is not None else None
        ),
    )


def make_analysis(score: int = 0) -> SimpleNamespace:
    return SimpleNamespace(
        score=score,
        risk_band="low" if score < 25 else "medium",
        signals=[
            {
                "id": "auth_results_unverifiable",
                "severity": "none",
                "contribution": 0,
                "reason": "Untrusted.",
                "evaluated": False,
                "category": "authentication",
            }
        ],
        intelligence_results={
            "domains": {},
            "hashes": {},
            "missing": [{"target": "otx:domains:example.test", "reason": "api_key_not_configured"}],
        },
        narrative=None,
        narrative_status="unavailable",
        narrative_reason="investigation pending",
        ai_status="disabled",
        ai_reason=None,
        ai_score=None,
        ai_findings=[],
        combined_score=None,
        combined_band=None,
        combined_override=None,
        ai_policy_version=None,
        ai_engine_version=None,
        engine_version="1.0.0",
        created_at=datetime(2026, 12, 2, 3, 30, tzinfo=UTC),
    )


def make_snapshot(
    *,
    uuid: str = UUID_A,
    digest: str | None = DIGEST_A,
    score: int = 0,
    verified: bool | None = True,
    subject: str = "Project meeting",
    links: list[dict[str, Any]] | None = None,
    attachments: int = 1,
    signals: int = 1,
) -> ReportExportSnapshot:
    return ReportExportSnapshot(
        email_id=uuid,
        generated_at="2026-12-02T12:00:00Z",
        evidence=ExportEvidence(
            email_id=uuid,
            status="parsed",
            sha256=digest,
            size_bytes=856,
            received_at="2026-12-02T03:30:00Z",
        ),
        analysis=ExportAnalysis(
            score=score,
            risk_band="low" if score < 25 else "medium",
            signals=[],
            missing_evidence=[],
            intelligence=ExportIntelligence(),
            narrative=None,
            narrative_status="unavailable",
            narrative_reason="investigation pending",
            engine_version="1.0.0",
            created_at="2026-12-02T03:30:00Z",
        ),
        metadata=ExportMetadata(
            subject=subject,
            from_address="analyst@example.test",
            from_display_name="Analyst",
            to_addresses=["staff@example.test"],
            cc_addresses=[],
            reply_to_addresses=[],
            date_header="Wed, 02 Dec 2026 03:30:00 +0000",
            date_parsed="2026-12-02T03:30:00Z",
            message_id="<abc@example.test>",
            headers={"return-path": ["<bounce@example.test>"]},
            body_charset="utf-8",
            links=links or [],
            multipart=True,
            part_count=3,
            max_depth=2,
            defect_count=0,
            defect_types=[],
            parser_version="phishguard-parser-2.3.3",
        ),
        attachments=[
            ExportAttachment(
                part_index=i,
                category="attachment",
                filename="Ünïcødé-文件.pdf",
                declared_content_type="application/pdf",
                detected_content_type="application/pdf",
                content_disposition="attachment",
                content_transfer_encoding="base64",
                size_bytes=1820,
                sha256="c" * 64,
                decode_ok=True,
            )
            for i in range(attachments)
        ],
        integrity=ExportIntegrity(evidence_present=True, verified=verified),
    )


def patch_snapshot_loaders(
    monkeypatch: pytest.MonkeyPatch,
    *,
    digest_a: str | None = DIGEST_A,
    digest_b: str | None = DIGEST_B,
    analyst_verdict: str | None = None,
) -> list[Any]:
    sessions: list[Any] = []

    async def load_evidence(session: Any, email_id: UUID) -> SimpleNamespace:
        sessions.append(session)
        return make_evidence(
            str(email_id),
            digest_a if str(email_id) == UUID_A else digest_b,
            analyst_verdict=analyst_verdict,
        )

    async def load_analysis(session: Any, email_id: UUID) -> SimpleNamespace:
        return make_analysis(0)

    async def load_parsed(session: Any, email_id: UUID) -> None:
        return None

    async def load_attachments(session: Any, parsed_id: UUID) -> list:
        return []

    def verify(evidence: SimpleNamespace, settings: Settings) -> ExportIntegrity:
        return ExportIntegrity(evidence_present=True, verified=True)

    monkeypatch.setattr(snapshot_module, "_load_evidence", load_evidence)
    monkeypatch.setattr(snapshot_module, "_load_analysis", load_analysis)
    monkeypatch.setattr(snapshot_module, "_load_parsed", load_parsed)
    monkeypatch.setattr(snapshot_module, "_load_attachments", load_attachments)
    monkeypatch.setattr(snapshot_module, "_verify_integrity", verify)
    return sessions


def settings() -> Settings:
    return Settings(_env_file=None, PHISHGUARD_ENVIRONMENT="test")


@pytest.mark.asyncio
async def test_snapshot_binds_digest_to_requested_uuid(monkeypatch: pytest.MonkeyPatch) -> None:
    sessions = patch_snapshot_loaders(monkeypatch)
    factory = FakeFactory(FakeSession())

    a = await assemble_report_snapshot(UUID(UUID_A), factory, settings())
    b = await assemble_report_snapshot(UUID(UUID_B), factory, settings())

    assert a.evidence.sha256 == DIGEST_A
    assert b.evidence.sha256 == DIGEST_B
    assert a.evidence.sha256 != b.evidence.sha256
    assert len(sessions) >= 2


@pytest.mark.asyncio
async def test_snapshot_uses_one_session_for_all_loaders(monkeypatch: pytest.MonkeyPatch) -> None:
    sessions = patch_snapshot_loaders(monkeypatch)
    factory = FakeFactory(FakeSession())
    await assemble_report_snapshot(UUID(UUID_A), factory, settings())
    assert len(set(map(id, sessions))) == 1


@pytest.mark.asyncio
async def test_unknown_uuid_raises_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    async def missing(session: Any, email_id: UUID) -> None:
        raise NotFoundError

    monkeypatch.setattr(snapshot_module, "_load_evidence", missing)
    with pytest.raises(NotFoundError):
        await assemble_report_snapshot(UUID(UUID_B), FakeFactory(FakeSession()), settings())


@pytest.mark.asyncio
async def test_missing_analysis_raises_not_analyzed(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_snapshot_loaders(monkeypatch)

    async def no_analysis(session: Any, email_id: UUID) -> None:
        raise AnalysisNotPerformedError

    monkeypatch.setattr(snapshot_module, "_load_analysis", no_analysis)
    with pytest.raises(AnalysisNotPerformedError):
        await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())


@pytest.mark.asyncio
async def test_missing_digest_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_snapshot_loaders(monkeypatch, digest_a=None)
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())
    assert snapshot.evidence.sha256 is None


@pytest.mark.asyncio
async def test_zero_score_and_provider_state_and_narrative_state_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_snapshot_loaders(monkeypatch)
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())
    assert snapshot.analysis.score == 0
    assert snapshot.analysis.risk_band == "low"
    assert snapshot.analysis.narrative_status == "unavailable"
    assert snapshot.analysis.signals
    assert snapshot.analysis.intelligence.missing[0].reason == "api_key_not_configured"


@pytest.mark.asyncio
async def test_a_stored_signal_with_a_category_survives_the_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every stored signal now carries a category. ExportSignal forbids unknown
    fields, so an undeclared one drops the whole signal without an error and the
    PDF findings table silently empties."""
    patch_snapshot_loaders(monkeypatch)
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())
    assert len(snapshot.analysis.signals) == 1
    assert snapshot.analysis.signals[0].id == "auth_results_unverifiable"
    assert snapshot.analysis.signals[0].category == "authentication"


@pytest.mark.asyncio
async def test_vt_consensus_and_otx_extra_fields_survive_the_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both provider shapes must be declared, or extra="forbid" drops them.

    ExportReputation did not declare validation/false_positive and ExportVtHash
    did not exist; a silent validation failure is how the PDF loses evidence.
    """

    patch_snapshot_loaders(monkeypatch)
    analysis = make_analysis()
    analysis.intelligence_results = {
        "domains": {},
        "hashes": {
            DIGEST_A: {
                "provider": "otx",
                "reputation": -3,
                "pulse_count": 50,
                "validation": ["whitelist"],
                "false_positive": False,
            }
        },
        "vt_hashes": {
            DIGEST_A: {
                "provider": "virustotal",
                "found": True,
                "malicious": 12,
                "engines_total": 71,
                "first_submission_at": "2025-12-06T00:00:00Z",
                "suggested_threat_label": "trojan.invoice",
            }
        },
        "missing": [],
    }

    async def load_analysis(session: Any, email_id: UUID) -> SimpleNamespace:
        return analysis

    monkeypatch.setattr(snapshot_module, "_load_analysis", load_analysis)
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())

    otx = snapshot.analysis.intelligence.hashes[DIGEST_A]
    assert otx.validation == ["whitelist"]
    assert otx.false_positive is False
    vt = snapshot.analysis.intelligence.vt_hashes[DIGEST_A]
    assert vt.malicious == 12
    assert vt.engines_total == 71
    assert vt.suggested_threat_label == "trojan.invoice"


@pytest.mark.parametrize("verified", [True, False, None])
@pytest.mark.asyncio
async def test_integrity_states_are_independent_of_digest(
    monkeypatch: pytest.MonkeyPatch, verified: bool | None
) -> None:
    patch_snapshot_loaders(monkeypatch)

    def verify(evidence: SimpleNamespace, settings: Settings) -> ExportIntegrity:
        return ExportIntegrity(evidence_present=True, verified=verified)

    monkeypatch.setattr(snapshot_module, "_verify_integrity", verify)
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())
    assert snapshot.evidence.sha256 == DIGEST_A
    assert snapshot.integrity.verified is verified


@pytest.mark.asyncio
async def test_evidence_storage_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_snapshot_loaders(monkeypatch)

    def failing_verify(evidence: SimpleNamespace, settings: Settings) -> ExportIntegrity:
        raise EvidenceStorageError

    monkeypatch.setattr(snapshot_module, "_verify_integrity", failing_verify)
    with pytest.raises(EvidenceStorageError):
        await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())


def test_pdf_is_valid_and_has_no_active_content() -> None:
    data = render_report_pdf(make_snapshot())
    assert data.startswith(b"%PDF-")
    assert b"/JavaScript" not in data
    assert b"/EmbeddedFile" not in data
    assert b"/URI" not in data
    assert b"/home/" not in data


def test_pdf_handles_long_url_unicode_and_many_rows() -> None:
    long_url = "https://" + "x" * 200 + ".example.test/" + "y" * 180
    snapshot = make_snapshot(
        subject="Ünïcødé 日本語 subject",
        links=[{"url": long_url, "host": "x" * 200 + ".example.test"}] * 12,
        attachments=10,
    )
    data = render_report_pdf(snapshot)
    assert data.startswith(b"%PDF-")
    assert len(data) > 15000


def test_signal_status_keeps_the_four_states_apart() -> None:
    def signal(**overrides: Any) -> SimpleNamespace:
        values: dict[str, Any] = {
            "evaluated": True,
            "contribution": 0,
            "severity": "none",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    assert signal_status(signal(evaluated=False)) == (
        "Not checked — evidence missing",
        "0 points — not checked",
    )
    assert signal_status(signal(contribution=20, severity="high")) == (
        "Counted in the score",
        "20 points",
    )
    assert signal_status(signal(contribution=-15, severity="none")) == (
        "Checked — benign",
        "-15 points",
    )
    # Verified auth that passed: evaluated, zero weight, severity none.
    assert signal_status(signal()) == ("Checked — neutral", "0 points")
    # A failed auth method the 30-point cap reduced to zero keeps its severity.
    assert signal_status(signal(severity="medium")) == ("Checked — cap reached", "0 points")


def test_analyst_verdict_label_keeps_states_apart() -> None:
    assert analyst_verdict_label(None) == "Not set"
    assert analyst_verdict_label("malicious") == "Malicious"
    assert analyst_verdict_label("safe") == "Safe"
    assert analyst_verdict_label("needs_review") == "Needs review"


@pytest.mark.asyncio
async def test_snapshot_carries_analyst_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_snapshot_loaders(monkeypatch, analyst_verdict="malicious")
    snapshot = await assemble_report_snapshot(UUID(UUID_A), FakeFactory(FakeSession()), settings())
    assert snapshot.evidence.analyst_verdict == "malicious"
    assert snapshot.evidence.analyst_verdict_at == "2026-12-15T08:00:00Z"
    # The automated result is untouched by the human decision.
    assert snapshot.analysis.score == 0
    assert snapshot.analysis.risk_band == "low"


def test_pdf_prints_analyst_verdict_beside_the_score(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    snapshot = make_snapshot()
    snapshot.evidence.analyst_verdict = "needs_review"
    pdf = tmp_path / "verdict.pdf"
    pdf.write_bytes(render_report_pdf(snapshot))
    pdftotext = shutil.which("pdftotext") or "pdftotext"
    text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(pdf), "-"],  # noqa: S607 - resolved above
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    flat = " ".join(text.split())
    assert "Analyst verdict" in flat
    assert "Needs review" in flat
    assert "recorded human decision" in flat
    assert "This is automated analysis, not a human analyst conclusion" not in flat


def test_pdf_prints_the_digest_consensus_without_a_verdict(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    snapshot = make_snapshot()
    snapshot.analysis.intelligence.vt_hashes = {
        DIGEST_A: ExportVtHash(
            provider="virustotal",
            found=True,
            malicious=23,
            engines_total=70,
            first_submission_at="2017-04-06T00:00:00Z",
            times_submitted=512,
            suggested_threat_label="trojan.invoice",
        )
    }
    pdf = tmp_path / "consensus.pdf"
    pdf.write_bytes(render_report_pdf(snapshot))
    pdftotext = shutil.which("pdftotext") or "pdftotext"
    text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(pdf), "-"],  # noqa: S607 - resolved above
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    flat = " ".join(text.split())
    assert "Digest consensus (VirusTotal)" in flat
    assert "23 of 70 engines" in flat
    # The label is wrapped inside a narrow column, so the check is on the
    # unwrapped text and not on the PDF's line breaks.
    assert "trojan.invoice" in flat.replace("\n", "")
    # Counts are evidence, never a verdict. The phrase "clean bill of health"
    # is the refusal, so only a bare verdict is forbidden.
    assert "safe" not in flat.lower()
    assert "is clean" not in flat.lower()
    assert "marked safe" not in flat.lower()


def test_pdf_keeps_the_automated_note_without_a_verdict(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    pdf = tmp_path / "no-verdict.pdf"
    pdf.write_bytes(render_report_pdf(make_snapshot()))
    pdftotext = shutil.which("pdftotext") or "pdftotext"
    text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(pdf), "-"],  # noqa: S607 - resolved above
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    flat = " ".join(text.split())
    assert "Analyst verdict" in flat
    assert "Not set" in flat
    assert "This is automated analysis, not a human analyst conclusion" in flat


def test_pdf_renders_multiple_pages() -> None:
    links = [{"url": f"https://example.test/{i}", "host": "example.test"} for i in range(40)]
    snapshot = make_snapshot(links=links)
    data = render_report_pdf(snapshot)
    assert data.count(b"/Type /Page") > 2


def test_pdf_text_contains_all_nine_sections(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    pdf = tmp_path / "report.pdf"
    pdf.write_bytes(render_report_pdf(make_snapshot()))
    pdftotext = shutil.which("pdftotext") or "pdftotext"
    text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(pdf), "-"],  # noqa: S607 - resolved above
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for title in (
        "Executive Summary",
        "Investigation Overview",
        "Email Metadata & Header Analysis",
        "Sender & Domain Analysis",
        "URL Analysis",
        "Attachment Analysis",
        "Threat Intelligence",
        "Detection Findings",
        "Evidence & Integrity",
        "Final Assessment",
    ):
        assert title in text


@pytest.fixture
def make_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    async def noop(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.create_engine", lambda settings: object())
    monkeypatch.setattr("app.main.create_session_factory", lambda engine: object())
    monkeypatch.setattr("app.main.dispose_engine", noop)
    monkeypatch.setattr("app.main.run_startup_recovery", noop)

    def factory() -> TestClient:
        app_settings = Settings(
            _env_file=None,
            PHISHGUARD_ENVIRONMENT="test",
            PHISHGUARD_EVIDENCE_ROOT=str(tmp_path / "evidence"),
        )
        return TestClient(create_app(app_settings))

    return factory


def test_pdf_endpoint_returns_safe_download(make_client, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_snapshot(email_id: UUID, session_factory: Any, settings: Settings):
        return make_snapshot(uuid=str(email_id))

    monkeypatch.setattr(export_module, "assemble_report_snapshot", fake_snapshot)
    with make_client() as client:
        response = client.get(f"/api/v1/emails/{UUID_A}/report.pdf")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-")
    assert f"PHISHGUARD-Investigation-{UUID_A}.pdf" in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert "storage_id" not in response.text


@pytest.mark.parametrize(
    "error,expected", [(NotFoundError(), 404), (AnalysisNotPerformedError(), 409)]
)
def test_pdf_endpoint_maps_domain_errors(
    make_client, monkeypatch: pytest.MonkeyPatch, error: Exception, expected: int
) -> None:
    async def failing(email_id: UUID, session_factory: Any, settings: Settings):
        raise error

    monkeypatch.setattr(export_module, "assemble_report_snapshot", failing)
    with make_client() as client:
        response = client.get(f"/api/v1/emails/{UUID_A}/report.pdf")
    assert response.status_code == expected


def test_pdf_endpoint_rejects_invalid_uuid(make_client) -> None:
    with make_client() as client:
        response = client.get("/api/v1/emails/not-a-uuid/report.pdf")
    assert response.status_code == 422


def test_pdf_has_accurate_two_pass_page_numbering(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    pdf = tmp_path / "paged.pdf"
    snapshot = make_snapshot(
        links=[{"url": f"https://example.test/{i}", "host": "example.test"} for i in range(30)]
    )
    pdf.write_bytes(render_report_pdf(snapshot))
    pdftotext = shutil.which("pdftotext") or "pdftotext"
    text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(pdf), "-"],  # noqa: S607 - resolved above
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    pages = [line.strip() for line in text.splitlines() if "Page " in line and " of " in line]
    total = pages[0].rsplit(" ", 1)[-1]
    assert len(pages) >= 2
    assert f"Page 1 of {total}" in pages[0]
    assert f"Page {total} of {total}" in pages[-1]


def test_pdf_has_no_active_actions_or_embedded_content() -> None:
    data = render_report_pdf(make_snapshot())
    for marker in (
        b"/JavaScript",
        b"/Launch",
        b"/OpenAction",
        b"/AA ",
        b"/URI",
        b"/GoToR",
        b"/SubmitForm",
        b"/ImportData",
        b"/EmbeddedFile",
        b"/FileAttachment",
    ):
        assert marker not in data


def test_footer_regions_are_non_overlapping_and_layout_is_stable() -> None:
    from app.services.report.pdf import (
        FOOTER_LINE_Y,
        FOOTER_MARGIN,
        FOOTER_PAGE_Y,
        FOOTER_TEXT_Y,
        _fit_footer_text,
        _footer_regions,
        _regions_overlap,
    )
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    assert FOOTER_TEXT_Y < FOOTER_LINE_Y
    assert FOOTER_PAGE_Y < FOOTER_TEXT_Y
    assert FOOTER_MARGIN > FOOTER_PAGE_Y

    regions = _footer_regions(A4[0])
    for i, a in enumerate(regions):
        for b in regions[i + 1 :]:
            assert not _regions_overlap(a, b), (a, b)

    c = canvas.Canvas(BytesIO())
    long_value = "2026-12-02T12:00:00.000000000000Z" + ("x" * 500)
    fitted, size = _fit_footer_text(c, long_value, max_width=40 * mm)
    font = "PHGSans" if "PHGSans" in c.getAvailableFonts() else "Helvetica"
    assert c.stringWidth(fitted, font, size) <= 40 * mm
    assert len(fitted) < len(long_value)


def test_footer_on_every_page_single_and_multi_page(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")
    pdftotext = shutil.which("pdftotext") or "pdftotext"

    # Single-page canvas uses the same fixed footer grid.
    single_buf = BytesIO()
    from app.services.report.pdf import NumberedCanvas, _page_decorator

    single = NumberedCanvas(single_buf, pagesize=A4)
    snapshot = make_snapshot()
    _page_decorator(snapshot)(single, SimpleNamespace(page=1))
    single.showPage()
    single.save()
    single_path = tmp_path / "single.pdf"
    single_path.write_bytes(single_buf.getvalue())
    single_text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(single_path), "-"], capture_output=True, text=True, check=True
    ).stdout
    assert "Generated" in single_text
    assert "Page 1 of 1" in single_text

    # Multi-page report has a footer on first, middle, and final pages.
    links = [{"url": f"https://example.test/{i}", "host": "example.test"} for i in range(30)]
    multi_path = tmp_path / "multi.pdf"
    multi_path.write_bytes(render_report_pdf(make_snapshot(links=links)))
    multi_text = subprocess.run(  # noqa: S603 - fixed local tool, no user input
        [pdftotext, str(multi_path), "-"], capture_output=True, text=True, check=True
    ).stdout
    pages = [page for page in multi_text.split("\f") if page.strip()]
    total = len(pages)
    assert total >= 3
    for index, page in enumerate(pages, start=1):
        assert "Generated" in page
        assert f"Page {index} of {total}" in page
