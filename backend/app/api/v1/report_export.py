"""On-demand PDF export for one persisted investigation."""

from __future__ import annotations

import asyncio
import logging
from uuid import UUID

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from app.api.dependencies import SessionFactoryDep, SettingsDep
from app.core.exceptions import AnalysisNotPerformedError, EvidenceStorageError, NotFoundError
from app.services.report import assemble_report_snapshot
from app.services.report.pdf import render_report_pdf

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/emails/{email_id}/report.pdf", response_class=Response)
async def export_report_pdf(
    email_id: UUID,
    settings: SettingsDep,
    session_factory: SessionFactoryDep,
) -> Response:
    """Return a static PDF built only from records addressed by ``email_id``."""
    try:
        snapshot = await assemble_report_snapshot(email_id, session_factory, settings)
        pdf_bytes = await asyncio.to_thread(render_report_pdf, snapshot)
    except (NotFoundError, AnalysisNotPerformedError, EvidenceStorageError):
        raise
    except Exception:
        logger.exception("PDF export failed for %s", email_id)
        raise HTTPException(status_code=500, detail="Report export failed.") from None

    filename = f"PHISHGUARD-Investigation-{email_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
