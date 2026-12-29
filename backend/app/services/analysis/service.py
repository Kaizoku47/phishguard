"""Deterministic analysis persistence.

Signal evaluation and scoring are pure. This module loads minimal immutable
snapshots, computes the deterministic result, collects supplementary
intelligence off the event loop, then writes one authoritative
``analysis_results`` row. It performs no filesystem or model work.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import Settings, get_settings
from app.core.exceptions import InvestigationFailedError, NotFoundError
from app.models import AnalysisResult, EmailAttachment, EmailEvidence, ParsedEmail
from app.models.analysis_result import NARRATIVE_DISABLED, NARRATIVE_UNAVAILABLE
from app.models.email_evidence import SOURCE_UPLOAD
from app.services.analysis.agent import AgentContext, investigate
from app.services.analysis.ai_engine import (
    AiEvidenceContext,
    AiScoringOutcome,
    body_excerpt,
    run_ai_scoring,
)
from app.services.analysis.ai_score import (
    AI_ENGINE_VERSION,
    AI_POLICY_VERSION,
    AI_REASON_DISABLED,
    AI_STATUS_AVAILABLE,
    AI_STATUS_DISABLED,
    combine_risk,
    score_ai_findings,
)
from app.services.analysis.intel import collect_intelligence
from app.services.analysis.preflight import check_preflight
from app.services.analysis.progress import (
    STAGE_AI_SCORING,
    STAGE_INTELLIGENCE_REPUTATION,
    STAGE_NARRATIVE,
    STAGE_PREFLIGHT,
    STAGE_SCORING,
    STAGE_SIGNALS,
    clear_investigation_stage,
    set_investigation_stage,
)
from app.services.analysis.score import ScoreResult, build_score_result
from app.services.analysis.signals import (
    evaluate_intelligence_signals,
    evaluate_signals,
    verified_auth_signals,
)
from app.services.mailbox.trusted import evaluate as evaluate_trusted_auth

SessionFactory = async_sessionmaker[Any]


@dataclass(frozen=True, slots=True)
class _ParsedSnapshot:
    """Minimal immutable parsed-field view used by deterministic signals."""

    subject: str | None
    text_body: str | None
    from_address: str | None
    from_display_name: str | None
    reply_to_addresses: list[str] | None
    links: list[dict[str, Any]] | None
    html_body: str | None
    date_header: str | None
    date_parsed: Any
    headers: dict[str, list[str]] | None


@dataclass(frozen=True, slots=True)
class _AttachmentSnapshot:
    """Minimal immutable attachment metadata used by signals and intel."""

    filename: str | None
    declared_content_type: str | None
    detected_content_type: str | None
    sha256: str | None


def _snapshot(
    parsed: ParsedEmail, attachments: list[EmailAttachment]
) -> tuple[_ParsedSnapshot, list[_AttachmentSnapshot]]:
    return (
        _ParsedSnapshot(
            subject=parsed.subject,
            text_body=parsed.text_body,
            from_address=parsed.from_address,
            from_display_name=parsed.from_display_name,
            reply_to_addresses=list(parsed.reply_to_addresses or []),
            links=[dict(link) for link in (parsed.links or []) if isinstance(link, dict)],
            html_body=parsed.html_body,
            date_header=parsed.date_header,
            date_parsed=parsed.date_parsed,
            headers={key: list(value) for key, value in (parsed.headers or {}).items()},
        ),
        [
            _AttachmentSnapshot(
                filename=item.filename,
                declared_content_type=item.declared_content_type,
                detected_content_type=item.detected_content_type,
                sha256=item.sha256,
            )
            for item in attachments
        ],
    )


async def analyse_and_persist(
    evidence_id: UUID,
    session_factory: SessionFactory,
    settings: Settings | None = None,
    progress: Callable[[str], None] | None = None,
) -> ScoreResult:
    """Calculate and persist at most one result for one evidence record.

    External intelligence runs in a worker thread and outside the database
    transaction. A second check for an existing result guards concurrent
    analysis attempts; the database unique constraint remains the final guard.
    """
    async with session_factory() as session:
        parsed = await session.scalar(
            select(ParsedEmail).where(ParsedEmail.email_evidence_id == evidence_id)
        )
        if parsed is None:
            raise NotFoundError
        evidence_source = (
            await session.scalar(
                select(EmailEvidence.source).where(EmailEvidence.id == evidence_id)
            )
            or SOURCE_UPLOAD
        )
        attachments = list(
            (
                await session.execute(
                    select(EmailAttachment).where(EmailAttachment.parsed_email_id == parsed.id)
                )
            ).scalars()
        )
        parsed_snapshot, attachment_snapshots = _snapshot(parsed, attachments)

    resolved_settings = settings or get_settings()
    try:
        if progress is not None:
            progress(STAGE_SIGNALS)
        signals = evaluate_signals(parsed_snapshot, attachment_snapshots)
        # Verified authentication results replace the always-unevaluated signal.
        # The check is cheap and pure, so it runs on the event loop.
        auth = evaluate_trusted_auth(
            parsed_snapshot.headers,
            resolved_settings.trusted_authserv_ids,
            source=evidence_source,
        )
        auth_signals = verified_auth_signals(auth)
        if auth_signals:
            signals = [signal for signal in signals if signal.id != "auth_results_unverifiable"]
            signals = [*signals, *auth_signals]
        if progress is not None:
            progress(STAGE_INTELLIGENCE_REPUTATION)
            intelligence = await asyncio.to_thread(
                collect_intelligence,
                parsed_snapshot,
                attachment_snapshots,
                resolved_settings,
                on_stage=progress,
            )
        else:
            intelligence = await asyncio.to_thread(
                collect_intelligence,
                parsed_snapshot,
                attachment_snapshots,
                resolved_settings,
            )
        # Provider-evidence signals run after collection and before scoring. A
        # failed lookup leaves the entry absent, so it contributes nothing.
        if progress is not None:
            progress(STAGE_SCORING)
        signals = [
            *signals,
            *evaluate_intelligence_signals(parsed_snapshot, intelligence, attachment_snapshots),
        ]
        result = build_score_result(signals)
    except Exception as exc:
        # The deterministic engine is compulsory too: a failure aborts the
        # investigation and stores no partial result.
        raise InvestigationFailedError from exc
    if progress is not None and resolved_settings.ai_scoring_enabled:
        progress(STAGE_AI_SCORING)
    ai_outcome = await _score_with_ai(
        resolved_settings,
        parsed_snapshot,
        attachment_snapshots,
        result.signals,
        intelligence.as_dict(),
    )
    if resolved_settings.ai_scoring_enabled and ai_outcome.status != AI_STATUS_AVAILABLE:
        # AI is compulsory when enabled (the default). No row is written, so the
        # operator can retry and the report never claims a deterministic-only
        # result as if the investigation had finished.
        raise InvestigationFailedError
    reasons = dict(ai_outcome.findings)
    evaluated_ids = [str(item["id"]) for item in result.signals if item.get("evaluated") is True]
    if ai_outcome.status == AI_STATUS_AVAILABLE:
        ai_table = score_ai_findings(reasons.keys(), evaluated_ids)
        ai_payload = [
            {**entry, "reason": reasons.get(str(entry["id"]), "")} for entry in ai_table.findings
        ]
        ai_score_value: int | None = ai_table.points
    else:
        ai_payload = []
        ai_score_value = None
    combined = combine_risk(
        result.score,
        result.signals,
        ai_score_value,
        ai_outcome.status,
        reasons.keys(),
    )
    if resolved_settings.agent_enabled:
        narrative_status, narrative_reason = NARRATIVE_UNAVAILABLE, "investigation pending"
    else:
        narrative_status, narrative_reason = NARRATIVE_DISABLED, "no AI agent configured"

    try:
        async with session_factory() as session, session.begin():
            existing = await session.scalar(
                select(AnalysisResult).where(AnalysisResult.email_evidence_id == evidence_id)
            )
            if existing is None:
                session.add(
                    AnalysisResult(
                        email_evidence_id=evidence_id,
                        score=result.score,
                        risk_band=result.risk_band,
                        signals=result.signals,
                        intelligence_results=intelligence.as_dict(),
                        narrative=None,
                        narrative_status=narrative_status,
                        narrative_reason=narrative_reason,
                        ai_status=ai_outcome.status,
                        ai_reason=ai_outcome.reason,
                        ai_score=ai_score_value,
                        ai_findings=ai_payload,
                        combined_score=combined.combined_score,
                        combined_band=combined.combined_band,
                        combined_override=combined.override,
                        ai_policy_version=AI_POLICY_VERSION,
                        ai_engine_version=AI_ENGINE_VERSION,
                        engine_version=result.engine_version,
                    )
                )
            return result
    except IntegrityError:
        # A concurrent analysis may insert the same row after both writers
        # observe no existing result. Confirm a winner before treating it as
        # idempotent; any other integrity failure still propagates.
        async with session_factory() as check:
            winner = await check.scalar(
                select(AnalysisResult).where(AnalysisResult.email_evidence_id == evidence_id)
            )
        if winner is None:
            raise
        return result


async def _score_with_ai(
    settings: Settings,
    parsed: _ParsedSnapshot,
    attachments: list[_AttachmentSnapshot],
    signals: list[dict[str, object]],
    intelligence: dict[str, Any],
) -> AiScoringOutcome:
    """Run the AI scoring engine off the event loop.

    The outcome is returned, not raised: the caller decides what a failed AI
    engine means. With scoring enabled (the default) it fails the investigation;
    when explicitly disabled the deterministic result is kept.
    """
    if not settings.ai_scoring_enabled:
        return AiScoringOutcome(AI_STATUS_DISABLED, AI_REASON_DISABLED)
    context = AiEvidenceContext(
        subject=parsed.subject,
        from_address=parsed.from_address,
        from_display_name=parsed.from_display_name,
        reply_to_addresses=tuple(parsed.reply_to_addresses or []),
        headers={key: list(value) for key, value in (parsed.headers or {}).items()},
        links=tuple(dict(link) for link in (parsed.links or [])),
        attachments=tuple(
            {
                "filename": item.filename,
                "declared_content_type": item.declared_content_type,
                "detected_content_type": item.detected_content_type,
                "sha256": item.sha256,
            }
            for item in attachments
        ),
        signals=tuple(signals),
        domains=dict(intelligence.get("domains") or {}),
        hashes=dict(intelligence.get("hashes") or {}),
        missing=tuple(
            item for item in (intelligence.get("missing") or []) if isinstance(item, dict)
        ),
        body_excerpt=body_excerpt(parsed.text_body, parsed.html_body),
    )
    try:
        return await asyncio.to_thread(run_ai_scoring, context, settings)
    except Exception:
        return AiScoringOutcome("unavailable", "ai_unavailable")


async def store_narrative(
    analysis_id: UUID,
    session_factory: SessionFactory,
    narrative: str | None,
    status: str,
    reason: str | None,
) -> None:
    """Update only the three supplementary narrative columns for one row."""
    statement = (
        update(AnalysisResult)
        .where(AnalysisResult.id == analysis_id)
        .values(narrative=narrative, narrative_status=status, narrative_reason=reason)
    )
    async with session_factory() as session, session.begin():
        result = await session.execute(statement)
    if result.rowcount != 1:
        raise NotFoundError


async def _load_agent_context(
    evidence_id: UUID, session_factory: SessionFactory
) -> tuple[UUID, AgentContext] | None:
    async with session_factory() as session:
        parsed = await session.scalar(
            select(ParsedEmail).where(ParsedEmail.email_evidence_id == evidence_id)
        )
        analysis = await session.scalar(
            select(AnalysisResult).where(AnalysisResult.email_evidence_id == evidence_id)
        )
        if parsed is None or analysis is None:
            return None
        attachments = list(
            (
                await session.execute(
                    select(EmailAttachment).where(EmailAttachment.parsed_email_id == parsed.id)
                )
            ).scalars()
        )
        context = AgentContext(
            headers=dict(parsed.headers or {}),
            signals=list(analysis.signals or []),
            links=[dict(link) for link in (parsed.links or []) if isinstance(link, dict)],
            attachments=[
                {
                    "filename": item.filename,
                    "declared_content_type": item.declared_content_type,
                    "detected_content_type": item.detected_content_type,
                    "sha256": item.sha256,
                }
                for item in attachments
            ],
            domains=dict((analysis.intelligence_results or {}).get("domains") or {}),
            hashes=dict((analysis.intelligence_results or {}).get("hashes") or {}),
            missing=list((analysis.intelligence_results or {}).get("missing") or []),
        )
        return analysis.id, context


async def run_investigation(
    evidence_id: UUID,
    session_factory: SessionFactory,
    settings: Settings | None = None,
    progress_key: UUID | None = None,
) -> ScoreResult:
    """Commit deterministic analysis first, then run the supplementary agent."""
    resolved = settings or get_settings()
    progress: Callable[[str], None] | None = None
    if progress_key is not None:

        def report_progress(stage: str) -> None:
            set_investigation_stage(progress_key, stage)

        progress = report_progress
        progress(STAGE_PREFLIGHT)
    try:
        # The guard runs first: when an enabled check cannot complete, the
        # investigation does not start and no partial report is stored.
        await asyncio.to_thread(check_preflight, resolved)
        result = await analyse_and_persist(
            evidence_id, session_factory, resolved, progress=progress
        )
        if not resolved.agent_enabled:
            return result

        loaded = await _load_agent_context(evidence_id, session_factory)
        if loaded is None:
            return result
        analysis_id, context = loaded
        if progress is not None:
            progress(STAGE_NARRATIVE)
        outcome = await asyncio.to_thread(investigate, context, resolved)
        await store_narrative(
            analysis_id,
            session_factory,
            outcome.narrative,
            outcome.status,
            outcome.reason,
        )
        return result
    finally:
        if progress_key is not None:
            clear_investigation_stage(progress_key)
