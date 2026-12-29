"""Report endpoint A10.

The report exposes only stored deterministic results and supplementary
narrative state. No raw body, attachment bytes, path or storage id is returned.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select

from app.api.dependencies import SessionFactoryDep
from app.core.exceptions import AnalysisNotPerformedError, NotFoundError
from app.models import AnalysisResult
from app.models.email_evidence import STATUS_DELETED
from app.services.analysis.reasons import label_for, reason_label, reason_text
from app.services.analysis.signals import missing_evidence as build_missing_evidence
from app.services.ingestion import get_evidence

router = APIRouter()


class SignalSchema(BaseModel):
    id: str
    severity: str
    contribution: int
    reason: str
    evaluated: bool
    # Optional so a stored row written before categories existed still
    # deserializes; new rows always carry it.
    category: str | None = None


class MissingEvidenceSchema(BaseModel):
    target: str
    reason: str
    reason_label: str | None = None
    reason_text: str | None = None


class ReputationEntrySchema(BaseModel):
    """One validated OTX-derived reputation entry.

    Only the fields produced by ``intel._extract_minimal_fields`` are accepted.
    Unknown fields are refused so a stale or tampered JSONB value cannot be
    serialized into the report unchecked.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    reputation: int | float | None = None
    pulse_count: int | None = None
    validation: list[str] | None = None
    false_positive: bool | None = None


class VtHashSchema(BaseModel):
    """One VirusTotal digest entry.

    ``found`` is false when the provider answered "no record", which is an
    answer and not a clean bill of health. Counts are kept separate from OTX
    pulses so the report can name the provider that said what.
    """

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


class RegistrationSchema(BaseModel):
    """One validated RDAP registration entry.

    This is the WHOIS record through the registry's own HTTPS service:
    registration and expiry dates, registrar, registrant (usually redacted),
    status flags and nameservers.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    registered_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    registrant: str | None = None
    expires_at: str | None = None
    status: list[str] | None = None
    nameservers: list[str] | None = None


class GeoSchema(BaseModel):
    """One validated mail-host location entry. No coordinates are stored."""

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    ip: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    city: str | None = None
    asn: int | None = None
    network: str | None = None


class DnsSchema(BaseModel):
    """One validated sender DNS entry.

    ``mail_exchangers`` and ``reverse_names`` are ``None`` when the answer was
    not determined, and ``[]`` when the resolver answered with no record. The
    two must stay distinguishable so a gap never reads as a clean answer.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str | None = None
    exists: bool | None = None
    mail_exchangers: list[str] | None = None
    primary_address: str | None = None
    reverse_names: list[str] | None = None


class IntelligenceSchema(BaseModel):
    domains: dict[str, ReputationEntrySchema] = {}
    hashes: dict[str, ReputationEntrySchema] = {}
    vt_hashes: dict[str, VtHashSchema] = {}
    urls: dict[str, ReputationEntrySchema] = {}
    registrations: dict[str, RegistrationSchema] = {}
    dns: dict[str, DnsSchema] = {}
    geo: dict[str, GeoSchema] = {}
    missing: list[MissingEvidenceSchema] = []


class AiFindingSchema(BaseModel):
    """One stored AI finding. Strict: an undeclared field must fail loudly."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str | None = None
    base_points: int = 0
    points: int = 0
    deducted_points: int = 0
    counted: bool = False
    shared_signals: list[str] = []
    label: str | None = None
    detail: str | None = None
    covers: list[str] = []
    reason: str | None = None


class ReportResponse(BaseModel):
    email_id: UUID
    score: int
    risk_band: str
    # Unified assessment. score/risk_band above stay deterministic.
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
    intelligence: IntelligenceSchema
    narrative: str | None
    narrative_status: str
    narrative_reason: str | None
    narrative_reason_text: str | None = None
    # A human decision stored on the evidence row. Display only: it never
    # changes the score or any other automated field.
    analyst_verdict: str | None = None
    analyst_verdict_at: str | None = None
    engine_version: str
    created_at: str


def _reputation_entries(value: Any) -> dict[str, ReputationEntrySchema]:
    """Validate nested reputation values before they reach the response model."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, ReputationEntrySchema] = {}
    for key, item in value.items():
        try:
            entries[str(key)] = ReputationEntrySchema.model_validate(item)
        except ValidationError:
            continue
    return entries


def _vt_hash_entries(value: Any) -> dict[str, VtHashSchema]:
    """Validate the VirusTotal digest entries before they reach the response."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, VtHashSchema] = {}
    for key, item in value.items():
        try:
            entries[str(key)] = VtHashSchema.model_validate(item)
        except ValidationError:
            continue
    return entries


def _registration_entries(value: Any) -> dict[str, RegistrationSchema]:
    """Validate nested RDAP values before they reach the response model."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, RegistrationSchema] = {}
    for key, item in value.items():
        try:
            entries[str(key)] = RegistrationSchema.model_validate(item)
        except ValidationError:
            continue
    return entries


def _dns_entries(value: Any) -> dict[str, DnsSchema]:
    """Validate nested sender-DNS values before they reach the response model."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, DnsSchema] = {}
    for key, item in value.items():
        try:
            entries[str(key)] = DnsSchema.model_validate(item)
        except ValidationError:
            continue
    return entries


def _geo_entries(value: Any) -> dict[str, GeoSchema]:
    """Validate nested geolocation values before they reach the response model."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, GeoSchema] = {}
    for key, item in value.items():
        try:
            entries[str(key)] = GeoSchema.model_validate(item)
        except ValidationError:
            continue
    return entries


def _missing_entries(value: Any) -> list[MissingEvidenceSchema]:
    """Keep only well-formed missing-evidence records; never coerce arbitrary values."""
    if not isinstance(value, list):
        return []
    result: list[MissingEvidenceSchema] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        target, reason = item.get("target"), item.get("reason")
        if isinstance(target, str) and isinstance(reason, str):
            result.append(
                MissingEvidenceSchema(
                    target=target,
                    reason=reason[:200],
                    reason_label=label_for(target, reason) or reason_label(reason),
                    reason_text=reason_text(reason),
                )
            )
    return result


def _iso(value: Any) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


@router.get("/emails/{email_id}/report", response_model=ReportResponse)
async def email_report(
    email_id: UUID,
    session_factory: SessionFactoryDep,
) -> ReportResponse:
    evidence = await get_evidence(email_id, session_factory)
    if evidence.status == STATUS_DELETED:
        raise NotFoundError

    async with session_factory() as session:
        analysis = await session.scalar(
            select(AnalysisResult).where(AnalysisResult.email_evidence_id == email_id)
        )
    if analysis is None:
        raise AnalysisNotPerformedError

    signals = [SignalSchema(**item) for item in (analysis.signals or [])]
    intel = analysis.intelligence_results or {}
    # Reuse the deterministic signal layer's contract: the authentication
    # target and its reason are defined there, not duplicated in the API.
    missing_evidence = [
        MissingEvidenceSchema(
            target=item["target"],
            reason=item["reason"],
            reason_label=label_for(item["target"], item["reason"]),
            # This reason is already a plain sentence from the signal layer.
            reason_text=item["reason"][:400],
        )
        for item in build_missing_evidence(signals)
    ]
    ai_status = str(analysis.ai_status or "disabled")
    ai_findings = [AiFindingSchema.model_validate(item) for item in (analysis.ai_findings or [])]
    combined_score = (
        analysis.combined_score if analysis.combined_score is not None else analysis.score
    )
    combined_band = analysis.combined_band or analysis.risk_band
    return ReportResponse(
        email_id=email_id,
        score=analysis.score,
        risk_band=analysis.risk_band,
        combined_score=combined_score,
        combined_band=combined_band,
        combined_override=analysis.combined_override,
        coverage="both" if ai_status == "available" else "deterministic_only",
        ai_status=ai_status,
        ai_reason=analysis.ai_reason,
        ai_score=analysis.ai_score,
        ai_findings=ai_findings,
        ai_policy_version=analysis.ai_policy_version,
        ai_engine_version=analysis.ai_engine_version,
        signals=signals,
        missing_evidence=missing_evidence,
        intelligence=IntelligenceSchema(
            domains=_reputation_entries(intel.get("domains")),
            hashes=_reputation_entries(intel.get("hashes")),
            vt_hashes=_vt_hash_entries(intel.get("vt_hashes")),
            urls=_reputation_entries(intel.get("urls")),
            registrations=_registration_entries(intel.get("registrations")),
            dns=_dns_entries(intel.get("dns")),
            geo=_geo_entries(intel.get("geo")),
            missing=_missing_entries(intel.get("missing")),
        ),
        narrative=analysis.narrative,
        narrative_status=analysis.narrative_status,
        narrative_reason=analysis.narrative_reason,
        narrative_reason_text=reason_text(analysis.narrative_reason),
        analyst_verdict=evidence.analyst_verdict,
        analyst_verdict_at=(
            _iso(evidence.analyst_verdict_at) if evidence.analyst_verdict_at else None
        ),
        engine_version=analysis.engine_version,
        created_at=_iso(analysis.created_at),
    )
