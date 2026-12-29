"""Local email endpoints A4-A9.

No raw body, attachment bytes, filesystem path or storage id is ever returned.
The report endpoint A10 is implemented in ``app/api/v1/analysis.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import exists, func, select

from app.api.dependencies import SessionFactoryDep, SettingsDep
from app.core.exceptions import NotFoundError, ParsingNotCompleteError, UnsupportedMediaTypeError
from app.models import AnalysisResult, AuditEvent, EmailEvidence, ParsedEmail
from app.models.audit_event import EVENT_ANALYST_VERDICT_SET
from app.models.email_evidence import (
    SOURCE_UPLOAD,
    STATUS_DELETED,
    STATUS_PARSE_FAILED,
    STATUS_PARSED,
)
from app.services.analysis.progress import get_investigation_stage
from app.services.analysis.service import run_investigation
from app.services.evidence import EvidenceStore
from app.services.ingestion import (
    delete_evidence,
    get_attachments,
    get_evidence,
    get_metadata,
    get_status,
    ingest_message,
    verify_integrity,
)
from app.services.mailbox.trusted import evaluate as evaluate_trusted_auth

router = APIRouter()


class UploadResponse(BaseModel):
    id: UUID
    status: str
    parse_status: str
    size_bytes: int
    sha256: str
    received_at: str | None = None


class AnalyzeResponse(BaseModel):
    """Result of an operator-requested investigation.

    The score is echoed because the caller already needs the report fetch; this
    simply avoids a second round-trip to discover the analysis exists.
    """

    id: UUID
    status: str
    score: int
    risk_band: str


class EmailListItem(BaseModel):
    """One row in the investigation list.

    Only metadata that is already stored is returned: no bodies, no attachment
    bytes, no storage identifiers, no mailbox credentials.
    """

    id: UUID
    subject: str | None = None
    from_address: str | None = None
    from_display_name: str | None = None
    to_addresses: list[str] | None = None
    received_at: str | None = None
    status: str
    source: str = SOURCE_UPLOAD
    # The IMAP folder a mailbox message was collected from. None for uploads.
    mailbox_folder: str | None = None
    score: int | None = None
    risk_band: str | None = None
    combined_score: int | None = None
    combined_band: str | None = None
    ai_status: str | None = None
    auth_status: str = "unverified"
    # The human label stored on the evidence row; never an input to the score.
    analyst_verdict: str | None = None


class EmailListResponse(BaseModel):
    items: list[EmailListItem]
    total: int
    limit: int
    offset: int


class AnalystVerdictRequest(BaseModel):
    """A human decision. ``null`` clears it; unknown keys are refused."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["malicious", "safe", "needs_review"] | None


class AnalystVerdictResponse(BaseModel):
    email_id: UUID
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None


class EmailStatusResponse(BaseModel):
    id: UUID
    status: str
    size_bytes: int
    sha256: str
    received_at: str | None = None
    parser_version: str | None = None
    defect_count: int | None = None
    limit_exceeded: str | None = None
    failure_reason: str | None = None
    deleted_at: str | None = None


class ParsedMetadataResponse(BaseModel):
    subject: str | None = None
    from_address: str | None = None
    from_display_name: str | None = None
    to_addresses: list[str] | None = None
    cc_addresses: list[str] | None = None
    reply_to_addresses: list[str] | None = None
    date_header: str | None = None
    date_parsed: str | None = None
    message_id: str | None = None
    headers: dict[str, list[str]] | None = None
    body_charset: str | None = None
    links: list[dict[str, Any]] | None = None
    multipart: bool = False
    part_count: int = 0
    max_depth: int = 0
    defect_count: int = 0
    defect_types: list[str] | None = None
    parser_version: str | None = None


class AttachmentItem(BaseModel):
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


class AttachmentListResponse(BaseModel):
    items: list[AttachmentItem]


class IntegrityResponse(BaseModel):
    evidence_present: bool
    verified: bool | None = None


class InvestigationProgressResponse(BaseModel):
    """Stage of an active investigation, or null when none is running."""

    stage: str | None = None


class DeleteResponse(BaseModel):
    id: UUID
    status: str
    parsed_rows_removed: int
    attachment_rows_removed: int
    analysis_results_removed: int
    file_removed: bool
    pending_cleanup: bool


def _content_type_is_valid(value: str | None) -> bool:
    """Accept a missing Content-Type or exactly message/rfc822 with parameters."""
    if value is None:
        return True
    return value.split(";", 1)[0].strip().lower() == "message/rfc822"


def _store(settings: Any) -> EvidenceStore:
    return EvidenceStore(settings.evidence_root, settings.max_upload_bytes)


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _auth_status(
    source: str,
    headers: dict[str, Any] | None,
    trusted_authserv_ids: list[str],
) -> str:
    """Summarise verified authentication for one list row.

    This deliberately reads the *parsed headers*, not the stored analysis
    result. Detection is now operator-driven, so a freshly collected mailbox
    message has no analysis row yet; deriving the chip from analysis would make
    every un-investigated message claim "unverified" even when the receiving
    provider wrote a valid SPF/DKIM/DMARC verdict.

    ``verified`` still means exactly what it did before: the results came from
    the configured mailbox and a validated receiving provider. Everything else
    stays ``unverified`` so the UI never implies a check happened when it did
    not.
    """
    if source != "mailbox":
        return "unverified"
    verdict = evaluate_trusted_auth(headers, trusted_authserv_ids, source=source)
    return "verified" if verdict.verified else "unverified"


@router.get("/emails", response_model=EmailListResponse)
async def list_emails(
    session_factory: SessionFactoryDep,
    settings: SettingsDep,
    source: str | None = Query(default=None),
    folder: str | None = Query(default=None, max_length=255),
    investigated: bool | None = Query(default=None),
    verdict: Literal["malicious", "safe", "needs_review", "none"] | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> EmailListResponse:
    """List stored evidence, newest first.

    The application is single-user and local, so there is no per-tenant filter:
    every row belongs to the operator. Deleted evidence is excluded.

    ``source`` narrows the list to one origin. The mailbox inbox passes
    ``mailbox`` and the report history passes ``upload``, so neither panel can
    show a message the other owns. An unknown value returns an empty page
    instead of silently listing everything.

    ``folder`` narrows mailbox messages to one IMAP folder. Without it the
    inbox shows every collected message, which is what an operator wants before
    choosing a folder.

    ``investigated`` narrows the list to messages with a stored analysis
    (``true``) or without one (``false``). Without it the list shows both.

    ``verdict`` narrows the list to one human analyst label. ``none`` lists
    messages without a label. Without it the list shows every label.
    """
    filters = [EmailEvidence.status != STATUS_DELETED]
    if source is not None:
        filters.append(EmailEvidence.source == source)
    if folder is not None:
        filters.append(EmailEvidence.mailbox_folder == folder)
    if investigated is not None:
        analyzed = (
            exists()
            .where(AnalysisResult.email_evidence_id == EmailEvidence.id)
            .correlate(EmailEvidence)
        )
        filters.append(analyzed if investigated else ~analyzed)
    if verdict is not None:
        filters.append(
            EmailEvidence.analyst_verdict.is_(None)
            if verdict == "none"
            else EmailEvidence.analyst_verdict == verdict
        )

    async with session_factory() as session:
        total = (
            await session.scalar(select(func.count()).select_from(EmailEvidence).where(*filters))
        ) or 0
        rows = (
            await session.execute(
                select(EmailEvidence, ParsedEmail, AnalysisResult)
                .outerjoin(ParsedEmail, ParsedEmail.email_evidence_id == EmailEvidence.id)
                .outerjoin(AnalysisResult, AnalysisResult.email_evidence_id == EmailEvidence.id)
                .where(*filters)
                .order_by(EmailEvidence.received_at.desc(), EmailEvidence.id.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()

    items = [
        EmailListItem(
            id=evidence.id,
            subject=parsed.subject if parsed is not None else None,
            from_address=parsed.from_address if parsed is not None else None,
            from_display_name=parsed.from_display_name if parsed is not None else None,
            to_addresses=parsed.to_addresses if parsed is not None else None,
            received_at=_iso(evidence.received_at),
            status=evidence.status,
            source=evidence.source,
            mailbox_folder=evidence.mailbox_folder,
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
            analyst_verdict=evidence.analyst_verdict,
            auth_status=_auth_status(
                evidence.source,
                parsed.headers if parsed is not None else None,
                settings.trusted_authserv_ids,
            ),
        )
        for evidence, parsed, analysis in rows
    ]
    return EmailListResponse(items=items, total=total, limit=limit, offset=offset)


def _progress_key(request: Request) -> UUID | None:
    """Read the optional browser progress key; an invalid value is ignored."""
    raw = request.headers.get("x-investigation-progress")
    if not raw:
        return None
    try:
        return UUID(raw.strip())
    except ValueError:
        return None


@router.post("/emails", response_model=UploadResponse, status_code=201)
async def upload_email(
    request: Request,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> UploadResponse:
    if not _content_type_is_valid(request.headers.get("content-type")):
        raise UnsupportedMediaTypeError
    progress_key = _progress_key(request)
    if progress_key is None:
        result = await ingest_message(
            request.stream(),
            request.headers.get("content-type"),
            settings,
            _store(settings),
            session_factory,
            request.app.state.upload_semaphore,
        )
    else:
        result = await ingest_message(
            request.stream(),
            request.headers.get("content-type"),
            settings,
            _store(settings),
            session_factory,
            request.app.state.upload_semaphore,
            progress_key=progress_key,
        )
    return UploadResponse(**result)


@router.get("/emails/{email_id}", response_model=EmailStatusResponse)
async def email_status(
    email_id: UUID,
    session_factory: SessionFactoryDep,
) -> EmailStatusResponse:
    return EmailStatusResponse(**await get_status(email_id, session_factory))


@router.get("/investigation-progress/{key}", response_model=InvestigationProgressResponse)
async def investigation_progress(key: UUID) -> InvestigationProgressResponse:
    """Read the active stage for the UI loading message. No details are exposed."""
    return InvestigationProgressResponse(stage=get_investigation_stage(key))


@router.get("/emails/{email_id}/metadata", response_model=ParsedMetadataResponse)
async def email_metadata(
    email_id: UUID,
    session_factory: SessionFactoryDep,
) -> ParsedMetadataResponse:
    return ParsedMetadataResponse(**await get_metadata(email_id, session_factory))


@router.get("/emails/{email_id}/attachments", response_model=AttachmentListResponse)
async def email_attachments(
    email_id: UUID,
    session_factory: SessionFactoryDep,
) -> AttachmentListResponse:
    items = await get_attachments(email_id, session_factory)
    return AttachmentListResponse(items=[AttachmentItem(**item) for item in items])


@router.get("/emails/{email_id}/integrity", response_model=IntegrityResponse)
async def email_integrity(
    email_id: UUID,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> IntegrityResponse:
    return IntegrityResponse(**await verify_integrity(email_id, _store(settings), session_factory))


@router.post("/emails/{email_id}/analyze", response_model=AnalyzeResponse, status_code=202)
async def analyze_email(
    email_id: UUID,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> AnalyzeResponse:
    """Run the investigation for one stored message, on the operator's request.

    Collection and detection are separate: mailbox polling only stores and
    parses a message, so the operator decides what gets scored. Calling this
    twice is safe — the analysis layer keeps at most one result per evidence
    record and returns the existing one rather than scoring again.

    202 rather than 200 because the external intelligence and narrative calls
    happen in the request; the UI then reads the report endpoint.
    """
    evidence = await get_evidence(email_id, session_factory)
    if evidence.status == STATUS_DELETED:
        raise NotFoundError
    if evidence.status not in (STATUS_PARSED, STATUS_PARSE_FAILED):
        raise ParsingNotCompleteError

    # An existing result is returned as-is. Re-running would repeat the external
    # intelligence and narrative calls (tens of seconds) and overwrite a stored
    # narrative with an identical one.
    async with session_factory() as session:
        existing = await session.scalar(
            select(AnalysisResult).where(AnalysisResult.email_evidence_id == email_id)
        )
    if existing is not None:
        return AnalyzeResponse(
            id=email_id,
            status="analysed",
            score=existing.score,
            risk_band=existing.risk_band,
        )

    try:
        result = await run_investigation(email_id, session_factory, settings, progress_key=email_id)
    except NotFoundError as exc:
        # No parsed row: the message was stored but the parse produced nothing.
        raise ParsingNotCompleteError from exc
    return AnalyzeResponse(
        id=email_id,
        status="analysed",
        score=result.score,
        risk_band=result.risk_band,
    )


@router.put("/emails/{email_id}/verdict", response_model=AnalystVerdictResponse)
async def set_analyst_verdict(
    email_id: UUID,
    payload: AnalystVerdictRequest,
    session_factory: SessionFactoryDep,
) -> AnalystVerdictResponse:
    """Record a human analyst verdict on one evidence row.

    The value is stored on ``email_evidence`` and the scoring engine never
    reads it, so the automated score stays deterministic whatever a person
    records here. ``analysis_results`` is not touched. Every set or clear
    writes one audit event with the new value only; message content is never
    copied into the trail.
    """
    async with session_factory() as session, session.begin():
        evidence = await session.scalar(select(EmailEvidence).where(EmailEvidence.id == email_id))
        if evidence is None or evidence.status == STATUS_DELETED:
            raise NotFoundError
        recorded_at = datetime.now(UTC) if payload.verdict is not None else None
        evidence.analyst_verdict = payload.verdict
        evidence.analyst_verdict_at = recorded_at
        session.add(
            AuditEvent(
                event_type=EVENT_ANALYST_VERDICT_SET,
                email_evidence_id=evidence.id,
                detail={"verdict": payload.verdict},
                actor="operator",
            )
        )
    return AnalystVerdictResponse(
        email_id=email_id,
        analyst_verdict=payload.verdict,
        analyst_verdict_at=_iso(recorded_at),
    )


@router.delete("/emails/{email_id}", response_model=DeleteResponse)
async def delete_email(
    email_id: UUID,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> DeleteResponse:
    result = await delete_evidence(email_id, _store(settings), session_factory)
    return DeleteResponse(**result)
