"""AI scoring policy table: fixed points, one cap, off-by-default switch."""

from __future__ import annotations

import re

import pytest
from app.core.config import Settings
from app.services.analysis.ai_score import (
    AI_CATEGORIES,
    AI_ENGINE_VERSION,
    AI_FINDING_CAP,
    AI_FINDING_ID_RE,
    AI_FINDING_ROWS,
    AI_FINDINGS,
    AI_POLICY_VERSION,
    AI_STATUS_AVAILABLE,
    AI_STATUS_DISABLED,
    AI_STATUS_FAILED,
    COVERAGE_BOTH,
    COVERAGE_DETERMINISTIC_ONLY,
    OVERRIDE_CREDENTIAL,
    OVERRIDE_INTEL,
    combine_risk,
    score_ai_findings,
)
from app.services.analysis.score import SIGNAL_WEIGHTS


def _settings(**overrides: object) -> Settings:
    return Settings(_env_file=None, **overrides)  # type: ignore[arg-type]


def test_every_finding_is_positive_and_has_plain_text() -> None:
    for finding in AI_FINDINGS.values():
        assert re.fullmatch(AI_FINDING_ID_RE, finding.id)
        assert finding.points > 0, finding.id
        assert finding.points <= AI_FINDING_CAP, finding.id
        assert finding.category in AI_CATEGORIES, finding.id
        assert finding.label.strip()
        assert finding.detail.strip().endswith((".", "command."))


def test_every_overlap_key_names_a_deterministic_signal() -> None:
    for finding in AI_FINDINGS.values():
        for key in finding.covers:
            assert key in SIGNAL_WEIGHTS, (finding.id, key)


def test_cap_is_lower_than_the_full_table_sum() -> None:
    """The cap must actually bind, otherwise it is not a cap."""
    assert sum(item.points for item in AI_FINDINGS.values()) > AI_FINDING_CAP


def test_empty_selection_scores_zero() -> None:
    result = score_ai_findings([])

    assert result.points == 0
    assert result.capped is False
    assert result.findings == []
    assert result.engine_version == AI_ENGINE_VERSION
    assert result.policy_version == AI_POLICY_VERSION


def test_duplicate_ids_count_once() -> None:
    one = score_ai_findings(["ai_pretexting"])
    twice = score_ai_findings(["ai_pretexting", "ai_pretexting"])

    assert one.points == twice.points == AI_FINDINGS["ai_pretexting"].points
    assert len(twice.findings) == 1


def test_total_is_capped() -> None:
    result = score_ai_findings(AI_FINDINGS.keys())

    assert result.points == AI_FINDING_CAP
    assert result.capped is True


def test_output_order_is_stable() -> None:
    forward = score_ai_findings(["ai_prompt_injection", "ai_credential_harvesting"])
    reverse = score_ai_findings(["ai_credential_harvesting", "ai_prompt_injection"])

    assert [item["id"] for item in forward.findings] == [
        "ai_credential_harvesting",
        "ai_prompt_injection",
    ]
    assert forward == reverse


def test_unknown_id_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown AI finding id"):
        score_ai_findings(["ai_made_up"])


def test_all_eight_coverage_categories_have_findings() -> None:
    assert set(AI_FINDINGS) and len(AI_FINDINGS) == len(AI_FINDING_ROWS)
    assert {item.category for item in AI_FINDINGS.values()} == set(AI_CATEGORIES)
    for category in AI_CATEGORIES:
        assert any(item.category == category for item in AI_FINDINGS.values()), category


def test_shared_evidence_reduces_points_instead_of_zeroing_the_finding() -> None:
    shared = score_ai_findings(
        ["ai_credential_harvesting"],
        deterministic_signal_ids=["display_name_brand_mismatch"],
    )
    alone = score_ai_findings(["ai_credential_harvesting"])

    assert shared.points == 8
    assert shared.findings[0]["base_points"] == 15
    assert shared.findings[0]["deducted_points"] == 7
    assert shared.findings[0]["counted"] is True
    assert shared.findings[0]["shared_signals"] == ["display_name_brand_mismatch"]
    assert alone.points == AI_FINDINGS["ai_credential_harvesting"].points
    assert alone.findings[0]["counted"] is True
    assert alone.findings[0]["shared_signals"] == []


def test_each_shared_signal_halves_the_remaining_points_with_a_floor_of_one() -> None:
    shared = score_ai_findings(
        ["ai_credential_harvesting"],
        deterministic_signal_ids=[
            "display_name_brand_mismatch",
            "url_credential_path",
            "html_form_count",
            "anchor_text_brand_mismatch",
            "url_credential_scheme",
        ],
    )

    assert shared.points == 1
    assert shared.findings[0]["counted"] is True
    assert len(shared.findings[0]["shared_signals"]) == 5


def test_unrelated_deterministic_signals_do_not_suppress() -> None:
    result = score_ai_findings(
        ["ai_credential_harvesting"],
        deterministic_signal_ids=["missing_date"],
    )

    assert result.points == AI_FINDINGS["ai_credential_harvesting"].points


def test_combine_uses_only_deterministic_score_when_ai_is_missing() -> None:
    for status in (AI_STATUS_DISABLED, AI_STATUS_FAILED):
        combined = combine_risk(30, [], None, status, ["ai_credential_harvesting"])
        assert combined.combined_score == 30
        assert combined.combined_band == "medium"
        assert combined.coverage == COVERAGE_DETERMINISTIC_ONLY
        assert combined.override is None


def test_combine_adds_bounded_ai_points() -> None:
    combined = combine_risk(30, [], 15, AI_STATUS_AVAILABLE, ["ai_payment_redirection"])

    assert combined.combined_score == 45
    assert combined.combined_band == "medium"
    assert combined.coverage == COVERAGE_BOTH
    assert combined.override is None


def test_combine_applies_the_ai_cap_even_if_called_with_a_big_number() -> None:
    combined = combine_risk(30, [], 999, AI_STATUS_AVAILABLE, [])

    assert combined.combined_score == 30 + AI_FINDING_CAP


def test_confirmed_intel_hit_raises_the_band_to_high() -> None:
    signals = [
        {"id": "url_reputation_hit", "severity": "high", "contribution": 20, "evaluated": True}
    ]
    combined = combine_risk(20, signals, 0, AI_STATUS_AVAILABLE, [])

    assert combined.combined_score == 20
    assert combined.combined_band == "high"
    assert combined.override == OVERRIDE_INTEL


def test_intel_override_also_applies_without_ai() -> None:
    signals = [
        {
            "id": "attachment_hash_reputation_hit",
            "severity": "high",
            "contribution": 20,
            "evaluated": True,
        }
    ]
    combined = combine_risk(20, signals, None, AI_STATUS_DISABLED, [])

    assert combined.combined_band == "high"
    assert combined.override == OVERRIDE_INTEL
    assert combined.coverage == COVERAGE_DETERMINISTIC_ONLY


def test_override_never_lowers_a_higher_band() -> None:
    signals = [
        {"id": "url_reputation_hit", "severity": "high", "contribution": 20, "evaluated": True}
    ]
    combined = combine_risk(85, signals, 0, AI_STATUS_AVAILABLE, [])

    assert combined.combined_band == "critical"
    assert combined.override is None


def test_credential_override_needs_selected_finding_and_a_high_signal() -> None:
    high_signal = [
        {
            "id": "display_name_brand_mismatch",
            "severity": "high",
            "contribution": 25,
            "evaluated": True,
        }
    ]
    fired = combine_risk(10, high_signal, 0, AI_STATUS_AVAILABLE, ["ai_credential_harvesting"])
    missing_signal = combine_risk(10, [], 0, AI_STATUS_AVAILABLE, ["ai_credential_harvesting"])
    missing_finding = combine_risk(10, high_signal, 0, AI_STATUS_AVAILABLE, [])

    assert fired.combined_band == "high"
    assert fired.override == OVERRIDE_CREDENTIAL
    assert missing_signal.combined_band == "low"
    assert missing_finding.combined_band == "low"


def test_ai_scoring_is_on_by_default() -> None:
    assert _settings().ai_scoring_enabled is True


def test_ai_scoring_can_still_be_disabled_explicitly() -> None:
    settings = _settings(PHISHGUARD_AI_SCORING_ENABLED=False)

    assert settings.ai_scoring_enabled is False


def test_ai_scoring_with_a_key_is_accepted() -> None:
    settings = _settings(PHISHGUARD_AGENT_API_KEY="not-a-placeholder-key")

    assert settings.ai_scoring_enabled is True
    assert settings.agent_enabled is False
