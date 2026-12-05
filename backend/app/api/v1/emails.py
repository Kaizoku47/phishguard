"""Local email endpoints A4-A9.

No raw body, attachment bytes, filesystem path or storage id is ever returned.
The report endpoint A10 is implemented in ``app/api/v1/analysis.py``.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select

from app.api.dependencies import SessionFactoryDep, SettingsDep
from app.core.exceptions import UnsupportedMediaTypeError
from app.models import AnalysisResult, EmailEvidence, ParsedEmail
from app.models.email_evidence import SOURCE_UPLOAD, STATUS_DELETED
from app.services.evidence import EvidenceStore
from app.services.ingestion import (
    delete_evidence,
    get_attachments,
    get_metadata,
    get_status,
    ingest_message,
    verify_integrity,
)

router = APIRouter()


class UploadResponse(BaseModel):
    id: UUID
    status: str
    parse_status: str
    size_bytes: int
    sha256: str
    received_at: str | None = None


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
    score: int | None = None
    risk_band: str | None = None
    auth_status: str = "unverified"


class EmailListResponse(BaseModel):
    items: list[EmailListItem]
    total: int
    limit: int
    offset: int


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


def _auth_status(source: str, signals: Any) -> str:
    """Summarise verified authentication for the list row.

    ``verified`` means the results came from the configured mailbox and a
    validated receiving provider. Everything else stays ``unverified`` so the UI
    never implies a check happened when it did not.
    """
    if source != "mailbox" or not isinstance(signals, list):
        return "unverified"
    ids = {
        item.get("id")
        for item in signals
        if isinstance(item, dict) and item.get("evaluated") is True
    }
    if "auth_results_verified" in ids:
        return "verified"
    return "unverified"


@router.get("/emails", response_model=EmailListResponse)
async def list_emails(
    session_factory: SessionFactoryDep,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> EmailListResponse:
    """List stored investigations, newest first.

    The application is single-user and local, so there is no per-tenant filter:
    every row belongs to the operator. Deleted evidence is excluded.
    """
    async with session_factory() as session:
        total = (
            await session.scalar(
                select(func.count())
                .select_from(EmailEvidence)
                .where(EmailEvidence.status != STATUS_DELETED)
            )
        ) or 0
        rows = (
            await session.execute(
                select(EmailEvidence, ParsedEmail, AnalysisResult)
                .outerjoin(ParsedEmail, ParsedEmail.email_evidence_id == EmailEvidence.id)
                .outerjoin(AnalysisResult, AnalysisResult.email_evidence_id == EmailEvidence.id)
                .where(EmailEvidence.status != STATUS_DELETED)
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
            score=analysis.score if analysis is not None else None,
            risk_band=analysis.risk_band if analysis is not None else None,
            auth_status=_auth_status(
                evidence.source, analysis.signals if analysis is not None else None
            ),
        )
        for evidence, parsed, analysis in rows
    ]
    return EmailListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/emails", response_model=UploadResponse, status_code=201)
async def upload_email(
    request: Request,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> UploadResponse:
    if not _content_type_is_valid(request.headers.get("content-type")):
        raise UnsupportedMediaTypeError
    result = await ingest_message(
        request.stream(),
        request.headers.get("content-type"),
        settings,
        _store(settings),
        session_factory,
        request.app.state.upload_semaphore,
    )
    return UploadResponse(**result)


@router.get("/emails/{email_id}", response_model=EmailStatusResponse)
async def email_status(
    email_id: UUID,
    session_factory: SessionFactoryDep,
) -> EmailStatusResponse:
    return EmailStatusResponse(**await get_status(email_id, session_factory))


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


@router.delete("/emails/{email_id}", response_model=DeleteResponse)
async def delete_email(
    email_id: UUID,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> DeleteResponse:
    result = await delete_evidence(email_id, _store(settings), session_factory)
    return DeleteResponse(**result)
