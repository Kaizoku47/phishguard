"""Website AI scoring policy: fixed table, cap 25, shared-signal halving."""

from __future__ import annotations

import re

import pytest
from app.services.analysis.ai_score import (
    AI_STATUS_AVAILABLE,
    AI_STATUS_DISABLED,
    AI_STATUS_FAILED,
    COVERAGE_BOTH,
    COVERAGE_DETERMINISTIC_ONLY,
)
from app.services.analysis.website_ai_score import (
    CREDENTIAL_FINDING_ID,
    OVERRIDE_CREDENTIAL,
    OVERRIDE_INTEL,
    WEBSITE_AI_CATEGORIES,
    WEBSITE_AI_ENGINE_VERSION,
    WEBSITE_AI_FINDING_CAP,
    WEBSITE_AI_FINDING_ID_RE,
    WEBSITE_AI_FINDING_ROWS,
    WEBSITE_AI_FINDINGS,
    WEBSITE_AI_POLICY_VERSION,
    combine_website_risk,
    score_website_ai_findings,
)
from app.services.analysis.website_score import WEBSITE_SIGNAL_WEIGHTS


def test_every_finding_is_positive_and_has_plain_text() -> None:
    for finding in WEBSITE_AI_FINDINGS.values():
        assert re.fullmatch(WEBSITE_AI_FINDING_ID_RE, finding.id)
        assert finding.points > 0, finding.id
        assert finding.points <= WEBSITE_AI_FINDING_CAP, finding.id
        assert finding.category in WEBSITE_AI_CATEGORIES, finding.id
        assert finding.label.strip()
        assert finding.detail.strip().endswith(".")


def test_every_overlap_key_names_a_website_signal() -> None:
    for finding in WEBSITE_AI_FINDINGS.values():
        for key in finding.covers:
            assert key in WEBSITE_SIGNAL_WEIGHTS, (finding.id, key)


def test_cap_is_lower_than_the_full_table_sum() -> None:
    assert sum(item.points for item in WEBSITE_AI_FINDINGS.values()) > WEBSITE_AI_FINDING_CAP


def test_all_categories_have_findings() -> None:
    assert len(WEBSITE_AI_FINDINGS) == len(WEBSITE_AI_FINDING_ROWS)
    assert {item.category for item in WEBSITE_AI_FINDINGS.values()} == set(WEBSITE_AI_CATEGORIES)


def test_category_coverage_targets() -> None:
    """Owner coverage targets: twelve groups, each with the required pattern count."""
    targets = {
        "credential_harvesting": (9, 10),
        "social_engineering": (6, 6),
        "impersonation": (7, 8),
        "deceptive_content": (11, 12),
        "technical_evasion": (6, 6),
        "payment_fraud": (7, 8),
        "advanced": (11, 12),
        "visual_impersonation": (6, 6),
        "business_email_compromise": (4, 4),
        "language": (4, 4),
        "context": (4, 4),
        "intent": (4, 4),
    }
    assert set(targets) == set(WEBSITE_AI_CATEGORIES)
    for category, (low, high) in targets.items():
        count = sum(1 for item in WEBSITE_AI_FINDINGS.values() if item.category == category)
        assert low <= count <= high, (category, count)
    assert len(WEBSITE_AI_FINDINGS) == 84


def test_empty_selection_scores_zero() -> None:
    result = score_website_ai_findings([])
    assert result.points == 0
    assert result.capped is False
    assert result.findings == []
    assert result.engine_version == WEBSITE_AI_ENGINE_VERSION
    assert result.policy_version == WEBSITE_AI_POLICY_VERSION


def test_duplicate_ids_count_once() -> None:
    one = score_website_ai_findings(["wai_urgency_manipulation"])
    twice = score_website_ai_findings(["wai_urgency_manipulation", "wai_urgency_manipulation"])
    assert one.points == twice.points
    assert len(twice.findings) == 1


def test_total_is_capped() -> None:
    result = score_website_ai_findings(WEBSITE_AI_FINDINGS.keys())
    assert result.points == WEBSITE_AI_FINDING_CAP
    assert result.capped is True


def test_output_order_is_stable() -> None:
    forward = score_website_ai_findings(["wai_prompt_injection", CREDENTIAL_FINDING_ID])
    reverse = score_website_ai_findings([CREDENTIAL_FINDING_ID, "wai_prompt_injection"])
    assert forward == reverse
    assert [item["id"] for item in forward.findings] == sorted(
        [CREDENTIAL_FINDING_ID, "wai_prompt_injection"]
    )


def test_unknown_id_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown AI finding id"):
        score_website_ai_findings(["wai_made_up"])


def test_shared_evidence_halves_points_with_a_floor_of_one() -> None:
    alone = score_website_ai_findings([CREDENTIAL_FINDING_ID])
    shared = score_website_ai_findings(
        [CREDENTIAL_FINDING_ID],
        deterministic_signal_ids=["url_credential_path", "page_login_form"],
    )
    assert alone.points == WEBSITE_AI_FINDINGS[CREDENTIAL_FINDING_ID].points
    assert shared.points == 4
    assert shared.findings[0]["deducted_points"] == 11
    assert shared.findings[0]["shared_signals"] == ["page_login_form", "url_credential_path"]

    floor = score_website_ai_findings(
        [CREDENTIAL_FINDING_ID],
        deterministic_signal_ids=[
            "url_credential_path",
            "page_login_form",
            "page_external_form_action",
            "lookalike_domain",
        ],
    )
    # 15 -> 8 -> 4 -> 2; lookalike_domain is not in this finding's covers.
    assert floor.points == 2
    assert floor.findings[0]["counted"] is True
    assert floor.findings[0]["shared_signals"] == [
        "page_external_form_action",
        "page_login_form",
        "url_credential_path",
    ]


def test_unrelated_signals_do_not_suppress() -> None:
    result = score_website_ai_findings(
        [CREDENTIAL_FINDING_ID], deterministic_signal_ids=["long_url"]
    )
    assert result.points == WEBSITE_AI_FINDINGS[CREDENTIAL_FINDING_ID].points


def test_combine_uses_only_deterministic_score_when_ai_is_missing() -> None:
    for status in (AI_STATUS_DISABLED, AI_STATUS_FAILED):
        combined = combine_website_risk(30, [], None, status, [CREDENTIAL_FINDING_ID])
        assert combined.combined_score == 30
        assert combined.combined_band == "medium"
        assert combined.coverage == COVERAGE_DETERMINISTIC_ONLY
        assert combined.override is None


def test_combine_adds_bounded_ai_points() -> None:
    combined = combine_website_risk(30, [], 15, AI_STATUS_AVAILABLE, ["wai_fear_tactics"])
    assert combined.combined_score == 45
    assert combined.combined_band == "medium"
    assert combined.coverage == COVERAGE_BOTH
    assert combined.override is None


def test_combine_applies_the_cap_and_clamp() -> None:
    big = combine_website_risk(30, [], 999, AI_STATUS_AVAILABLE, [])
    assert big.combined_score == 30 + WEBSITE_AI_FINDING_CAP
    clamped = combine_website_risk(90, [], 25, AI_STATUS_AVAILABLE, [])
    assert clamped.combined_score == 100


def test_provider_url_hit_raises_band_to_high() -> None:
    for signal_id in ("url_reputation_hit", "vt_url_reputation_hit"):
        signals = [{"id": signal_id, "severity": "high", "contribution": 20, "evaluated": True}]
        combined = combine_website_risk(20, signals, 0, AI_STATUS_AVAILABLE, [])
        assert combined.combined_band == "high"
        assert combined.override == OVERRIDE_INTEL


def test_intel_override_applies_without_ai() -> None:
    signals = [
        {"id": "url_reputation_hit", "severity": "high", "contribution": 20, "evaluated": True}
    ]
    combined = combine_website_risk(20, signals, None, AI_STATUS_DISABLED, [])
    assert combined.combined_band == "high"
    assert combined.override == OVERRIDE_INTEL
    assert combined.coverage == COVERAGE_DETERMINISTIC_ONLY


def test_whitelist_marker_cancels_the_intel_override() -> None:
    """Known sites can have stale threat-list pulses; they keep the low band."""
    for signal_id in ("url_reputation_hit", "vt_url_reputation_hit"):
        signals = [
            {"id": signal_id, "severity": "high", "contribution": 20, "evaluated": True},
            {
                "id": "benign_domain_whitelisted",
                "severity": "none",
                "contribution": -20,
                "evaluated": True,
            },
        ]
        combined = combine_website_risk(0, signals, 0, AI_STATUS_AVAILABLE, [])
        assert combined.combined_score == 0
        assert combined.combined_band == "low"
        assert combined.override is None


def test_whitelist_marker_does_not_hide_a_high_score() -> None:
    signals = [
        {"id": "url_reputation_hit", "severity": "high", "contribution": 20, "evaluated": True},
        {
            "id": "benign_domain_whitelisted",
            "severity": "none",
            "contribution": -20,
            "evaluated": True,
        },
    ]
    combined = combine_website_risk(60, signals, 0, AI_STATUS_AVAILABLE, [])
    assert combined.combined_band == "high"
    assert combined.override is None


def test_override_never_lowers_a_higher_band() -> None:
    signals = [
        {"id": "url_reputation_hit", "severity": "high", "contribution": 20, "evaluated": True}
    ]
    combined = combine_website_risk(85, signals, 0, AI_STATUS_AVAILABLE, [])
    assert combined.combined_band == "critical"
    assert combined.override is None


def test_credential_override_needs_finding_and_high_signal() -> None:
    high_signal = [
        {"id": "page_login_form", "severity": "high", "contribution": 15, "evaluated": True}
    ]
    fired = combine_website_risk(10, high_signal, 0, AI_STATUS_AVAILABLE, [CREDENTIAL_FINDING_ID])
    missing_signal = combine_website_risk(10, [], 0, AI_STATUS_AVAILABLE, [CREDENTIAL_FINDING_ID])
    missing_finding = combine_website_risk(10, high_signal, 0, AI_STATUS_AVAILABLE, [])
    assert fired.combined_band == "high"
    assert fired.override == OVERRIDE_CREDENTIAL
    assert missing_signal.combined_band == "low"
    assert missing_finding.combined_band == "low"
