"""Build one UUID-bound, read-only report snapshot for PDF export.

Every value comes from persisted records addressed by the requested email UUID.
The snapshot is an immutable Pydantic model; the PDF renderer receives no
request parameters, filesystem paths or client-supplied report content.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.exceptions import AnalysisNotPerformedError, EvidenceStorageError, NotFoundError
from app.models import AnalysisResult, EmailAttachment, EmailEvidence, ParsedEmail
from app.models.email_evidence import STATUS_DELETED
from app.services.analysis.signals import missing_evidence as build_missing_evidence
from app.services.evidence.store import EvidenceError, EvidenceNotFoundError, EvidenceStore

SessionFactory = async_sessionmaker[AsyncSession]


class ExportSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    severity: str
    contribution: int
    reason: str
    evaluated: bool
    # Stored since the signal-category change. Undeclared here, every stored
    # signal would fail validation and be dropped silently by _signals(), which
    # emptied the PDF findings table without any error.
    category: str | None = None


class ExportMissingEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    reason: str


class ExportReputation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    reputation: int | float | None = None
    pulse_count: int | None = None
    # Stored by the OTX adapter. Undeclared, the whole entry is dropped silently,
    # which is how the PDF lost them.
    validation: list[str] | None = None
    false_positive: bool | None = None


class ExportVtHash(BaseModel):
    """One VirusTotal digest entry. ``found: false`` means no record, not clean."""

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    found: bool | None = None
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    engines_total: int | None = None
    first_submission_at: str | None = None
    times_submitted: int | None = None
    reputation: int | None = None
    suggested_threat_label: str | None = None


class ExportRegistration(BaseModel):
    """WHOIS-equivalent registry entry. Every stored key is declared: the model
    refuses unknown fields, so an undeclared one would drop the whole entry."""

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    registered_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    registrant: str | None = None
    expires_at: str | None = None
    status: list[str] | None = None
    nameservers: list[str] | None = None


class ExportDns(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    exists: bool | None = None
    mail_exchangers: list[str] | None = None
    primary_address: str | None = None
    reverse_names: list[str] | None = None


class ExportGeo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    ip: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    city: str | None = None
    asn: int | None = None
    network: str | None = None


class ExportIntelligence(BaseModel):
    domains: dict[str, ExportReputation] = Field(default_factory=dict)
    hashes: dict[str, ExportReputation] = Field(default_factory=dict)
    vt_hashes: dict[str, ExportVtHash] = Field(default_factory=dict)
    registrations: dict[str, ExportRegistration] = Field(default_factory=dict)
    dns: dict[str, ExportDns] = Field(default_factory=dict)
    geo: dict[str, ExportGeo] = Field(default_factory=dict)
    missing: list[ExportMissingEvidence] = Field(default_factory=list)


class ExportEvidence(BaseModel):
    email_id: str
    status: str
    sha256: str | None = None
    size_bytes: int
    received_at: str | None = None
    parser_version: str | None = None
    defect_count: int | None = None
    failure_reason: str | None = None
    # Human decision, displayed beside the automated score and kept out of it.
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None


class ExportIntegrity(BaseModel):
    evidence_present: bool
    verified: bool | None = None
    verification_timestamp: str | None = None


class ExportMetadata(BaseModel):
    subject: str | None = None
    from_address: str | None = None
    from_display_name: str | None = None
    to_addresses: list[str] = Field(default_factory=list)
    cc_addresses: list[str] = Field(default_factory=list)
    reply_to_addresses: list[str] = Field(default_factory=list)
    date_header: str | None = None
    date_parsed: str | None = None
    message_id: str | None = None
    headers: dict[str, list[str]] = Field(default_factory=dict)
    body_charset: str | None = None
    links: list[dict[str, Any]] = Field(default_factory=list)
    multipart: bool | None = None
    part_count: int | None = None
    max_depth: int | None = None
    defect_count: int | None = None
    defect_types: list[str] = Field(default_factory=list)
    parser_version: str | None = None


class ExportAttachment(BaseModel):
    part_index: int
    category: str
    filename: str | None = None
    declared_content_type: str | None = None
    detected_content_type: str | None = None
    content_disposition: str | None = None
    content_transfer_encoding: str | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    decode_ok: bool


class ExportAiFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    category: str | None = None
    base_points: int = 0
    points: int = 0
    deducted_points: int = 0
    counted: bool = False
    shared_signals: list[str] = Field(default_factory=list)
    label: str | None = None
    detail: str | None = None
    covers: list[str] = Field(default_factory=list)
    reason: str | None = None


class ExportAnalysis(BaseModel):
    score: int
    risk_band: str
    signals: list[ExportSignal] = Field(default_factory=list)
    missing_evidence: list[ExportMissingEvidence] = Field(default_factory=list)
    intelligence: ExportIntelligence = Field(default_factory=ExportIntelligence)
    narrative: str | None = None
    narrative_status: str
    narrative_reason: str | None = None
    engine_version: str
    created_at: str
    # AI scoring engine result. Additive: score/risk_band above stay deterministic.
    ai_status: str = "disabled"
    ai_reason: str | None = None
    ai_score: int | None = None
    ai_findings: list[ExportAiFinding] = Field(default_factory=list)
    combined_score: int | None = None
    combined_band: str | None = None
    combined_override: str | None = None
    coverage: str = "deterministic_only"
    ai_policy_version: str | None = None
    ai_engine_version: str | None = None


class ReportExportSnapshot(BaseModel):
    email_id: str
    generated_at: str
    evidence: ExportEvidence
    analysis: ExportAnalysis
    metadata: ExportMetadata = Field(default_factory=ExportMetadata)
    attachments: list[ExportAttachment] = Field(default_factory=list)
    integrity: ExportIntegrity


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _signals(value: Any) -> list[ExportSignal]:
    result: list[ExportSignal] = []
    if not isinstance(value, list):
        return result
    for item in value:
        try:
            result.append(ExportSignal.model_validate(item))
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _missing(value: Any) -> list[ExportMissingEvidence]:
    result: list[ExportMissingEvidence] = []
    if not isinstance(value, list):
        return result
    for item in value:
        try:
            result.append(ExportMissingEvidence.model_validate(item))
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _reputations(value: Any) -> dict[str, ExportReputation]:
    result: dict[str, ExportReputation] = {}
    if not isinstance(value, dict):
        return result
    for key, item in value.items():
        try:
            result[str(key)] = ExportReputation.model_validate(item)
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _vt_hashes(value: Any) -> dict[str, ExportVtHash]:
    result: dict[str, ExportVtHash] = {}
    if not isinstance(value, dict):
        return result
    for key, item in value.items():
        try:
            result[str(key)] = ExportVtHash.model_validate(item)
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _registrations(value: Any) -> dict[str, ExportRegistration]:
    result: dict[str, ExportRegistration] = {}
    if not isinstance(value, dict):
        return result
    for key, item in value.items():
        try:
            result[str(key)] = ExportRegistration.model_validate(item)
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _dns(value: Any) -> dict[str, ExportDns]:
    result: dict[str, ExportDns] = {}
    if not isinstance(value, dict):
        return result
    for key, item in value.items():
        try:
            result[str(key)] = ExportDns.model_validate(item)
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _geo(value: Any) -> dict[str, ExportGeo]:
    result: dict[str, ExportGeo] = {}
    if not isinstance(value, dict):
        return result
    for key, item in value.items():
        try:
            result[str(key)] = ExportGeo.model_validate(item)
        except (ValidationError, TypeError, ValueError):
            continue
    return result


def _ai_findings(value: Any) -> list[ExportAiFinding]:
    """Validate every stored AI finding. Never drop one silently."""
    result: list[ExportAiFinding] = []
    if not isinstance(value, list):
        return result
    for item in value:
        result.append(ExportAiFinding.model_validate(item))
    return result


def _analysis_snapshot(analysis: AnalysisResult) -> ExportAnalysis:
    intelligence = analysis.intelligence_results or {}
    signals = _signals(analysis.signals)
    ai_status = str(analysis.ai_status or "disabled")
    return ExportAnalysis(
        score=int(analysis.score),
        risk_band=str(analysis.risk_band),
        signals=signals,
        missing_evidence=_missing(build_missing_evidence(signals)),
        intelligence=ExportIntelligence(
            domains=_reputations(intelligence.get("domains")),
            hashes=_reputations(intelligence.get("hashes")),
            vt_hashes=_vt_hashes(intelligence.get("vt_hashes")),
            registrations=_registrations(intelligence.get("registrations")),
            dns=_dns(intelligence.get("dns")),
            geo=_geo(intelligence.get("geo")),
            missing=_missing(intelligence.get("missing")),
        ),
        narrative=analysis.narrative,
        narrative_status=str(analysis.narrative_status),
        narrative_reason=analysis.narrative_reason,
        engine_version=str(analysis.engine_version),
        created_at=_iso(analysis.created_at) or "",
        ai_status=ai_status,
        ai_reason=analysis.ai_reason,
        ai_score=analysis.ai_score,
        ai_findings=_ai_findings(analysis.ai_findings),
        combined_score=(
            analysis.combined_score if analysis.combined_score is not None else int(analysis.score)
        ),
        combined_band=str(analysis.combined_band or analysis.risk_band),
        combined_override=analysis.combined_override,
        coverage="both" if ai_status == "available" else "deterministic_only",
        ai_policy_version=analysis.ai_policy_version,
        ai_engine_version=analysis.ai_engine_version,
    )


def _metadata_snapshot(parsed: ParsedEmail | None) -> ExportMetadata:
    if parsed is None:
        return ExportMetadata()
    headers = parsed.headers if isinstance(parsed.headers, dict) else {}
    clean_headers: dict[str, list[str]] = {}
    for key, value in headers.items():
        if isinstance(value, list):
            clean_headers[str(key)] = [str(item) for item in value]
    links = parsed.links if isinstance(parsed.links, list) else []
    return ExportMetadata(
        subject=parsed.subject,
        from_address=parsed.from_address,
        from_display_name=parsed.from_display_name,
        to_addresses=[str(item) for item in parsed.to_addresses or []],
        cc_addresses=[str(item) for item in parsed.cc_addresses or []],
        reply_to_addresses=[str(item) for item in parsed.reply_to_addresses or []],
        date_header=parsed.date_header,
        date_parsed=_iso(parsed.date_parsed),
        message_id=parsed.message_id,
        headers=clean_headers,
        body_charset=parsed.body_charset,
        links=[dict(link) for link in links if isinstance(link, dict)],
        multipart=bool(parsed.multipart),
        part_count=parsed.part_count,
        max_depth=parsed.max_depth,
        defect_count=parsed.defect_count,
        defect_types=[str(item) for item in parsed.defect_types or []],
        parser_version=parsed.parser_version,
    )


def _attachments_snapshot(items: list[EmailAttachment]) -> list[ExportAttachment]:
    result: list[ExportAttachment] = []
    for item in items:
        result.append(
            ExportAttachment(
                part_index=int(item.part_index),
                category=str(item.category),
                filename=item.filename,
                declared_content_type=item.declared_content_type,
                detected_content_type=item.detected_content_type,
                content_disposition=item.content_disposition,
                content_transfer_encoding=item.content_transfer_encoding,
                size_bytes=item.size_bytes,
                sha256=item.sha256,
                decode_ok=bool(item.decode_ok),
            )
        )
    return result


async def _load_evidence(session: AsyncSession, email_id: UUID) -> EmailEvidence:
    evidence = await session.scalar(select(EmailEvidence).where(EmailEvidence.id == email_id))
    if evidence is None or evidence.status == STATUS_DELETED:
        raise NotFoundError
    return evidence


async def _load_analysis(session: AsyncSession, email_id: UUID) -> AnalysisResult:
    analysis = await session.scalar(
        select(AnalysisResult).where(AnalysisResult.email_evidence_id == email_id)
    )
    if analysis is None:
        raise AnalysisNotPerformedError
    return analysis


async def _load_parsed(session: AsyncSession, email_id: UUID) -> ParsedEmail | None:
    return await session.scalar(
        select(ParsedEmail).where(ParsedEmail.email_evidence_id == email_id)
    )


async def _load_attachments(session: AsyncSession, parsed_email_id: UUID) -> list[EmailAttachment]:
    rows = await session.execute(
        select(EmailAttachment)
        .where(EmailAttachment.parsed_email_id == parsed_email_id)
        .order_by(EmailAttachment.part_index)
    )
    return list(rows.scalars().all())


def _verify_integrity(evidence: EmailEvidence, settings: Settings) -> ExportIntegrity:
    store = EvidenceStore(settings.evidence_root, settings.max_upload_bytes)
    try:
        verified = store.verify(evidence.storage_id, evidence.sha256)
    except EvidenceNotFoundError:
        return ExportIntegrity(evidence_present=False, verified=None)
    except EvidenceError as exc:
        raise EvidenceStorageError from exc
    return ExportIntegrity(evidence_present=True, verified=verified)


async def assemble_report_snapshot(
    email_id: UUID,
    session_factory: SessionFactory,
    settings: Settings,
) -> ReportExportSnapshot:
    """Load one UUID's persisted investigation data without mutating it."""
    async with session_factory() as session:
        evidence = await _load_evidence(session, email_id)
        analysis = await _load_analysis(session, email_id)
        parsed = await _load_parsed(session, email_id)
        attachments = await _load_attachments(session, parsed.id) if parsed is not None else []
        export_evidence = ExportEvidence(
            email_id=str(evidence.id),
            status=str(evidence.status),
            sha256=evidence.sha256 or None,
            size_bytes=int(evidence.size_bytes),
            received_at=_iso(evidence.received_at),
            parser_version=evidence.parser_version,
            defect_count=evidence.defect_count,
            failure_reason=evidence.failure_reason,
            analyst_verdict=evidence.analyst_verdict,
            analyst_verdict_at=_iso(evidence.analyst_verdict_at),
        )
        export_analysis = _analysis_snapshot(analysis)
        export_metadata = _metadata_snapshot(parsed)
        export_attachments = _attachments_snapshot(attachments)

    # This read-only verification deliberately bypasses verify_integrity(),
    # which writes an audit event on mismatch. No database write occurs here.
    integrity = _verify_integrity(evidence, settings)
    return ReportExportSnapshot(
        email_id=str(email_id),
        generated_at=_iso(datetime.now(UTC)) or "",
        evidence=export_evidence,
        analysis=export_analysis,
        metadata=export_metadata,
        attachments=export_attachments,
        integrity=integrity,
    )
