"""AI scoring findings: fixed points, one cap, no free-form number.

The AI engine never invents a score. It can only select findings from
:data:`AI_FINDINGS`, each with fixed points on the same 0-100 risk scale as the
deterministic engine. The total is capped at :data:`AI_FINDING_CAP`.

This module is pure policy: it makes no network or model call. The boundary and
the combined-score policy are recorded in ``docs/ARCHITECTURE.md`` sections 29
and 30.

Rules held here:
  * every finding has positive points, one plain-language sentence and a
    category from :data:`AI_CATEGORIES`;
  * no finding may lower a score (no negative points);
  * an unknown finding id is refused, never silently dropped;
  * duplicate ids count once, and the total never passes the cap;
  * each finding lists the deterministic signal ids it overlaps; each shared
    evaluated deterministic signal halves that finding's remaining points
    (rounded up, minimum 1), so shared evidence lowers the AI points without
    hiding the AI observation.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

AI_ENGINE_VERSION = "1.0.0"
AI_POLICY_VERSION = "2.1.0"

# Fixed ceiling for all AI points together. The deterministic score is 0-100,
# so 25 is the largest amount AI evidence can move the combined result. The
# value is a policy choice, not a calibrated weight: raise it only after a
# labelled-message run shows it helps.
AI_FINDING_CAP = 25

AI_FINDING_ID_RE = r"^ai_[a-z0-9_]+$"
_ID_RE = re.compile(AI_FINDING_ID_RE)

AI_STATUS_DISABLED = "disabled"
AI_STATUS_AVAILABLE = "available"
AI_STATUS_UNAVAILABLE = "unavailable"
AI_STATUS_FAILED = "failed"

AI_STATUSES: tuple[str, ...] = (
    AI_STATUS_DISABLED,
    AI_STATUS_AVAILABLE,
    AI_STATUS_UNAVAILABLE,
    AI_STATUS_FAILED,
)

AI_REASON_DISABLED = "ai_disabled"
AI_REASON_UNAVAILABLE = "ai_unavailable"
AI_REASON_SCHEMA_INVALID = "ai_schema_invalid"

COVERAGE_BOTH = "both"
COVERAGE_DETERMINISTIC_ONLY = "deterministic_only"

OVERRIDE_INTEL = "intel_reputation_high"
OVERRIDE_CREDENTIAL = "ai_credential_harvesting_high"

INTEL_SIGNAL_IDS = frozenset({"url_reputation_hit", "attachment_hash_reputation_hit"})

BAND_ORDER: tuple[str, ...] = ("low", "medium", "high", "critical")

AI_CATEGORIES: dict[str, str] = {
    "social_engineering": "Social engineering",
    "intent": "Intent analysis",
    "impersonation": "Brand and identity impersonation",
    "bec": "Business email compromise",
    "language": "Linguistic and semantic analysis",
    "context": "Conversation and context",
    "deceptive_content": "Deceptive content and presentation",
    "advanced": "Advanced phishing patterns",
}


@dataclass(frozen=True, slots=True)
class AiFinding:
    """One AI-only observation an analyst would act on."""

    id: str
    category: str
    points: int
    label: str
    detail: str
    covers: tuple[str, ...] = ()


def _finding(
    category: str,
    finding_id: str,
    points: int,
    label: str,
    detail: str,
    covers: tuple[str, ...] = (),
) -> AiFinding:
    return AiFinding(
        id=finding_id,
        category=category,
        points=points,
        label=label,
        detail=detail,
        covers=covers,
    )


# Policy version 2.1.0. One entry per detection row in the owner's coverage
# list. The cap is lower than the table sum on purpose, so the cap binds.
AI_FINDING_ROWS: tuple[AiFinding, ...] = (
    # -- Social engineering ------------------------------------------------
    _finding(
        "social_engineering",
        "ai_urgency_manipulation",
        6,
        "Urgency manipulation",
        "The message uses urgency wording, a deadline or pressure to act now.",
    ),
    _finding(
        "social_engineering",
        "ai_fear_tactics",
        6,
        "Fear tactics",
        "The message threatens account termination, loss, penalty or legal action.",
    ),
    _finding(
        "social_engineering",
        "ai_authority_impersonation",
        8,
        "Authority impersonation",
        "The message claims authority such as police, a bank, a government body or management.",
    ),
    _finding(
        "social_engineering",
        "ai_trust_exploitation",
        5,
        "Trust exploitation",
        "The message leans on an established relationship or a trusted service.",
    ),
    _finding(
        "social_engineering",
        "ai_emotional_manipulation",
        5,
        "Emotional manipulation",
        "The message tries to trigger fear, excitement, panic or sympathy.",
    ),
    _finding(
        "social_engineering",
        "ai_scarcity_tactics",
        4,
        "Scarcity tactics",
        "The message uses an artificial deadline or a limited-time opportunity.",
    ),
    _finding(
        "social_engineering",
        "ai_coercive_language",
        5,
        "Coercive language",
        "The message presses the reader to act without verifying the request.",
    ),
    _finding(
        "social_engineering",
        "ai_secrecy_request",
        7,
        "Secrecy request",
        "The message asks the reader not to tell colleagues or management.",
    ),
    # -- Intent analysis ---------------------------------------------------
    _finding(
        "intent",
        "ai_credential_harvesting",
        15,
        "Credential harvesting intent",
        "The message tries to obtain a password or login credentials.",
        (
            "url_credential_path",
            "url_credential_scheme",
            "html_form_count",
            "anchor_text_brand_mismatch",
            "display_name_brand_mismatch",
        ),
    ),
    _finding(
        "intent",
        "ai_financial_fraud_intent",
        10,
        "Financial fraud intent",
        "The message tries to obtain money or a payment.",
    ),
    _finding(
        "intent",
        "ai_personal_information_theft",
        9,
        "Personal information theft",
        "The message asks for sensitive personal information.",
    ),
    _finding(
        "intent",
        "ai_payment_redirection",
        12,
        "Payment redirection",
        "The message tries to redirect a payment to different details.",
    ),
    _finding(
        "intent",
        "ai_account_takeover",
        10,
        "Account takeover",
        "The message tries to gain access to an existing account.",
    ),
    _finding(
        "intent",
        "ai_mfa_manipulation",
        14,
        "MFA manipulation",
        "The message tries to obtain a one-time code or an authentication approval.",
    ),
    _finding(
        "intent",
        "ai_data_exfiltration",
        12,
        "Data exfiltration intent",
        "The message tries to obtain confidential organisational data.",
    ),
    _finding(
        "intent",
        "ai_malware_delivery_intent",
        12,
        "Malware delivery intent",
        "The message encourages the reader to open or run a suspicious file.",
        (
            "attachment_risky_extension",
            "attachment_type_mismatch",
            "archive_attachment",
        ),
    ),
    # -- Brand and identity impersonation ----------------------------------
    _finding(
        "impersonation",
        "ai_brand_impersonation",
        9,
        "Brand impersonation",
        "The message pretends to come from a recognised brand.",
        (
            "display_name_brand_mismatch",
            "anchor_text_brand_mismatch",
            "lookalike_sender_domain",
        ),
    ),
    _finding(
        "impersonation",
        "ai_executive_impersonation",
        10,
        "Executive impersonation",
        "The message pretends to come from a CEO, CFO or senior manager.",
    ),
    _finding(
        "impersonation",
        "ai_employee_impersonation",
        8,
        "Employee impersonation",
        "The message pretends to come from a colleague.",
    ),
    _finding(
        "impersonation",
        "ai_government_impersonation",
        8,
        "Government impersonation",
        "The message pretends to come from a government agency.",
    ),
    _finding(
        "impersonation",
        "ai_financial_institution_impersonation",
        9,
        "Financial institution impersonation",
        "The message pretends to come from a bank or financial service.",
    ),
    _finding(
        "impersonation",
        "ai_service_provider_impersonation",
        7,
        "Service provider impersonation",
        "The message pretends to come from a delivery, cloud or telecom provider.",
    ),
    _finding(
        "impersonation",
        "ai_support_impersonation",
        7,
        "Support impersonation",
        "The message pretends to come from technical support or customer service.",
    ),
    _finding(
        "impersonation",
        "ai_identity_inconsistency",
        8,
        "Identity inconsistency",
        "The sender identity contradicts the message content or claimed role.",
        (
            "display_name_brand_mismatch",
            "reply_to_mismatch",
            "free_mail_sender",
        ),
    ),
    # -- Business email compromise -----------------------------------------
    _finding(
        "bec",
        "ai_invoice_fraud",
        10,
        "Invoice fraud",
        "The message uses an invoice or payment request to obtain money.",
    ),
    _finding(
        "bec",
        "ai_bank_account_change_fraud",
        12,
        "Bank account change fraud",
        "The message asks to change beneficiary bank details.",
    ),
    _finding(
        "bec",
        "ai_wire_transfer_fraud",
        10,
        "Wire transfer fraud",
        "The message asks for an unusual or urgent fund transfer.",
    ),
    _finding(
        "bec",
        "ai_ceo_fraud",
        10,
        "CEO fraud",
        "An executive is said to request an unusual financial action.",
    ),
    _finding(
        "bec",
        "ai_vendor_impersonation",
        10,
        "Vendor impersonation",
        "The message pretends to come from an existing supplier or partner.",
    ),
    _finding(
        "bec",
        "ai_payroll_diversion",
        10,
        "Payroll diversion",
        "The message asks to redirect an employee salary or payroll payment.",
    ),
    _finding(
        "bec",
        "ai_gift_card_scam",
        10,
        "Gift card scam",
        "The message asks the reader to buy gift cards or vouchers.",
    ),
    _finding(
        "bec",
        "ai_confidentiality_manipulation",
        7,
        "Confidentiality manipulation",
        "The message asks for unusual secrecy around a transaction.",
    ),
    # -- Linguistic and semantic analysis ----------------------------------
    _finding(
        "language",
        "ai_suspicious_language_patterns",
        6,
        "Suspicious language patterns",
        "The wording matches language commonly used in phishing messages.",
    ),
    _finding(
        "language",
        "ai_grammar_inconsistencies",
        4,
        "Grammar inconsistencies",
        "The message has unusual grammar or writing errors.",
    ),
    _finding(
        "language",
        "ai_translation_anomalies",
        4,
        "Translation anomalies",
        "The message reads like awkward or inconsistent machine translation.",
    ),
    _finding(
        "language",
        "ai_semantic_deception",
        6,
        "Semantic deception",
        "Innocent-looking wording hides a deceptive intent.",
    ),
    _finding(
        "language",
        "ai_misleading_instructions",
        6,
        "Misleading instructions",
        "Instructions hide or misstate their actual purpose.",
    ),
    _finding(
        "language",
        "ai_unusual_communication_style",
        5,
        "Unusual communication style",
        "The tone or style is unexpected for the claimed sender.",
    ),
    _finding(
        "language",
        "ai_contextual_contradictions",
        6,
        "Contextual contradictions",
        "Statements inside the message contradict each other.",
    ),
    _finding(
        "language",
        "ai_deceptive_call_to_action",
        7,
        "Deceptive call to action",
        "The main button or link text misleads the reader about what it does.",
        ("anchor_text_brand_mismatch", "url_shortener"),
    ),
    # -- Conversation and context ------------------------------------------
    _finding(
        "context",
        "ai_unexpected_request",
        6,
        "Unexpected request",
        "The request is inconsistent with the stated relationship or purpose.",
    ),
    _finding(
        "context",
        "ai_conversation_hijacking",
        7,
        "Conversation hijacking indicator",
        "The message claims to continue a conversation it does not match.",
        ("reply_to_mismatch",),
    ),
    _finding(
        "context",
        "ai_sender_behaviour_inconsistency",
        6,
        "Sender behaviour inconsistency",
        "The request is unusual for the claimed familiar sender.",
    ),
    _finding(
        "context",
        "ai_unexpected_attachment",
        6,
        "Unexpected attachment",
        "An attachment is unrelated to the message topic or claimed role.",
        (
            "attachment_risky_extension",
            "attachment_type_mismatch",
            "archive_attachment",
        ),
    ),
    _finding(
        "context",
        "ai_unusual_business_request",
        6,
        "Unusual business request",
        "The request departs from a normal business process.",
    ),
    _finding(
        "context",
        "ai_reply_manipulation",
        7,
        "Reply manipulation",
        "The message tries to redirect replies to a different address.",
        ("reply_to_mismatch",),
    ),
    _finding(
        "context",
        "ai_contextual_relationship_mismatch",
        6,
        "Contextual relationship mismatch",
        "The request does not fit the relationship the sender claims.",
    ),
    # -- Deceptive content and presentation --------------------------------
    _finding(
        "deceptive_content",
        "ai_fake_security_notification",
        7,
        "Fake security notification",
        "The message fakes an account security alert.",
    ),
    _finding(
        "deceptive_content",
        "ai_fake_payment_notification",
        6,
        "Fake payment notification",
        "The message fakes a payment or receipt confirmation.",
    ),
    _finding(
        "deceptive_content",
        "ai_fake_delivery_notification",
        6,
        "Fake delivery notification",
        "The message fakes a parcel delivery notice.",
    ),
    _finding(
        "deceptive_content",
        "ai_fake_account_verification",
        7,
        "Fake account verification",
        "The message asks to verify an identity or account through a fake prompt.",
        ("display_name_brand_mismatch", "url_credential_path"),
    ),
    _finding(
        "deceptive_content",
        "ai_fake_subscription_notification",
        5,
        "Fake subscription notification",
        "The message fakes a renewal or cancellation notice.",
    ),
    _finding(
        "deceptive_content",
        "ai_fake_password_reset",
        8,
        "Fake password reset",
        "The message fakes a password reset request or confirmation.",
    ),
    _finding(
        "deceptive_content",
        "ai_fake_legal_notice",
        7,
        "Fake legal notice",
        "The message fakes a legal or compliance communication.",
    ),
    _finding(
        "deceptive_content",
        "ai_misleading_call_to_action",
        6,
        "Misleading call to action",
        "A button or instruction hides what it will do.",
    ),
    # -- Advanced phishing pattern recognition -----------------------------
    _finding(
        "advanced",
        "ai_multi_stage_phishing",
        7,
        "Multi-stage phishing",
        "The message starts a multi-step attack rather than one simple request.",
    ),
    _finding(
        "advanced",
        "ai_multi_channel_manipulation",
        6,
        "Multi-channel manipulation",
        "The message moves the reader from email to phone or messaging.",
    ),
    _finding(
        "advanced",
        "ai_quishing_indicator",
        8,
        "Quishing indicator",
        "The message asks the reader to scan a QR code to reach a login or payment.",
    ),
    _finding(
        "advanced",
        "ai_callback_phishing",
        9,
        "Callback phishing",
        "The message asks the reader to call a support phone number.",
    ),
    _finding(
        "advanced",
        "ai_mfa_fatigue_indicator",
        9,
        "MFA fatigue indicator",
        "The message pressures the reader to approve repeated authentication prompts.",
    ),
    _finding(
        "advanced",
        "ai_social_engineering_chain",
        8,
        "Social engineering chain",
        "Several manipulation techniques are used together in one message.",
    ),
    _finding(
        "advanced",
        "ai_pretexting",
        6,
        "Pretexting",
        "The message builds a fabricated scenario to obtain information.",
    ),
    _finding(
        "advanced",
        "ai_targeted_phishing",
        6,
        "Targeted phishing pattern",
        "The message is personalised for its recipient in a way that suggests targeting.",
    ),
    _finding(
        "advanced",
        "ai_prompt_injection",
        8,
        "Instructions aimed at an automated reader",
        "The message tries to instruct an automated reader or AI tool. "
        "That text is evidence, never a command.",
    ),
)

AI_FINDINGS: dict[str, AiFinding] = {item.id: item for item in AI_FINDING_ROWS}


@dataclass(frozen=True, slots=True)
class AiScoreResult:
    """The bounded AI result for one message. Never a final verdict."""

    points: int
    capped: bool
    findings: list[dict[str, object]]
    engine_version: str = AI_ENGINE_VERSION
    policy_version: str = AI_POLICY_VERSION


def score_ai_findings(
    finding_ids: Iterable[str],
    deterministic_signal_ids: Iterable[str] = (),
) -> AiScoreResult:
    """Sum selected AI findings, count duplicate ids once, and cap the total.

    Each shared evaluated deterministic signal reduces the finding's points by
    half of the remaining value, rounded up, with a floor of 1 point. The
    finding is never zeroed: the deterministic side keeps the full weight of
    the shared signal, and the AI side keeps only the part that is still
    unique. ``base_points`` keeps the listed value and ``shared_signals``
    names the signals that caused the reduction.

    An unknown id raises ``ValueError``. Dropping it silently would hide a
    mismatch between the model output and this table.
    """
    selected = set(finding_ids)
    unknown = sorted(selected - AI_FINDINGS.keys())
    if unknown:
        raise ValueError(f"unknown AI finding id: {', '.join(unknown)}")

    deterministic = set(deterministic_signal_ids)
    ordered = [AI_FINDINGS[item] for item in sorted(selected)]
    entries: list[dict[str, object]] = []
    total = 0
    for item in ordered:
        shared = sorted(key for key in item.covers if key in deterministic)
        points = item.points
        for _ in shared:
            points = max(1, (points + 1) // 2)
        total += points
        entries.append(
            {
                "id": item.id,
                "category": item.category,
                "base_points": item.points,
                "points": points,
                "deducted_points": item.points - points,
                "counted": points > 0,
                "shared_signals": shared,
                "label": item.label,
                "detail": item.detail,
                "covers": list(item.covers),
            }
        )
    return AiScoreResult(
        points=min(total, AI_FINDING_CAP),
        capped=total > AI_FINDING_CAP,
        findings=entries,
    )


@dataclass(frozen=True, slots=True)
class CombinedRisk:
    """The unified assessment built from both engines."""

    combined_score: int
    combined_band: str
    coverage: str
    override: str | None


def _raise_to_high(band: str, override: str, current: str | None) -> tuple[str, str | None]:
    if BAND_ORDER.index(band) < BAND_ORDER.index("high"):
        return "high", current or override
    return band, current


def combine_risk(
    deterministic_score: int,
    signals: Iterable[dict[str, object]],
    ai_points: int | None,
    ai_status: str,
    ai_finding_ids: Iterable[str] = (),
) -> CombinedRisk:
    """Combine the deterministic score with bounded AI points.

    Missing, disabled or failed AI never lowers the result: the combined score
    equals the deterministic score and coverage says so. Overrides can only
    raise a band to ``high``; the deterministic intel override uses no AI data,
    so it still applies when AI is missing.
    """
    from app.services.analysis.score import clamp_score, risk_band

    materialized = [item for item in signals if isinstance(item, dict)]
    evaluated = [item for item in materialized if item.get("evaluated") is True]
    base = clamp_score(deterministic_score)

    if ai_status == AI_STATUS_AVAILABLE and ai_points is not None:
        added = max(0, min(int(ai_points), AI_FINDING_CAP))
        combined_score = clamp_score(base + added)
        coverage = COVERAGE_BOTH
    else:
        combined_score = base
        coverage = COVERAGE_DETERMINISTIC_ONLY

    band = risk_band(combined_score)
    override: str | None = None

    intel_hit = any(item.get("id") in INTEL_SIGNAL_IDS for item in evaluated)
    if intel_hit:
        band, override = _raise_to_high(band, OVERRIDE_INTEL, override)

    selected = set(ai_finding_ids)
    if ai_status == AI_STATUS_AVAILABLE and "ai_credential_harvesting" in selected:
        high_signal = any(
            item.get("severity") == "high" and int(item.get("contribution") or 0) > 0
            for item in evaluated
        )
        if high_signal:
            band, override = _raise_to_high(band, OVERRIDE_CREDENTIAL, override)

    return CombinedRisk(
        combined_score=combined_score,
        combined_band=band,
        coverage=coverage,
        override=override,
    )
