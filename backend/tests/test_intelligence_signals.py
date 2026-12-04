"""Provider-evidence signals: URL reputation, domain age, provider whitelist.

These read already-collected intelligence, so they are pure and need no network.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from app.services.analysis.intel import IntelligenceResult
from app.services.analysis.score import build_score_result
from app.services.analysis.signals import (
    evaluate_intelligence_signals,
    evaluate_signals,
)


def parsed(**overrides: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "from_address": "Alice <alice@example.test>",
        "from_display_name": "Alice",
        "reply_to_addresses": [],
        "links": [],
        "html_body": None,
        "date_header": "Tue, 01 Dec 2026 08:00:00 +0000",
        "date_parsed": datetime(2026, 12, 1, 8, 0, tzinfo=UTC),
        "headers": {},
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def intel(
    domains: dict[str, Any] | None = None,
    urls: dict[str, Any] | None = None,
    registrations: dict[str, Any] | None = None,
) -> IntelligenceResult:
    return IntelligenceResult(
        domains=domains or {},
        urls=urls or {},
        registrations=registrations or {},
    )


def ids(signals: list[Any]) -> dict[str, int]:
    return {signal.id: signal.contribution for signal in signals}


def test_url_reputation_hit_fires_only_on_positive_pulse_count() -> None:
    hit = intel(urls={"https://bad.test/x": {"provider": "otx", "pulse_count": 37}})
    fired = ids(evaluate_intelligence_signals(parsed(), hit))
    assert fired["url_reputation_hit"] == 20

    clean = intel(urls={"https://ok.test/x": {"provider": "otx", "pulse_count": 0}})
    assert "url_reputation_hit" not in ids(evaluate_intelligence_signals(parsed(), clean))

    # A failed lookup leaves the entry absent: no signal, no penalty.
    missing = intel()
    assert evaluate_intelligence_signals(parsed(), missing) == []


def test_newly_and_recently_registered_sender_domain() -> None:
    fresh = intel(registrations={"example.test": {"provider": "rdap", "age_days": 4}})
    assert ids(evaluate_intelligence_signals(parsed(), fresh))["newly_registered_domain"] == 25

    recent = intel(registrations={"example.test": {"provider": "rdap", "age_days": 45}})
    assert ids(evaluate_intelligence_signals(parsed(), recent))["recently_registered_domain"] == 12

    old = intel(registrations={"example.test": {"provider": "rdap", "age_days": 4000}})
    assert evaluate_intelligence_signals(parsed(), old) == []


def test_domain_age_only_considers_the_sender_domain() -> None:
    # A brand-new *link* domain must not score: the signal is about the sender.
    intel_result = intel(registrations={"link.test": {"provider": "rdap", "age_days": 2}})
    signals = evaluate_intelligence_signals(
        parsed(from_address="Alice <alice@example.test>"), intel_result
    )
    assert "newly_registered_domain" not in ids(signals)


def test_provider_whitelist_is_a_benign_signal() -> None:
    whitelisted = intel(
        domains={
            "example.test": {
                "provider": "otx",
                "pulse_count": 0,
                "validation": ["Whitelisted domain", "Akamai Popular Domain"],
            }
        }
    )
    fired = ids(evaluate_intelligence_signals(parsed(), whitelisted))
    assert fired["benign_domain_whitelisted"] == -20

    unknown = intel(domains={"example.test": {"provider": "otx", "pulse_count": 50}})
    assert "benign_domain_whitelisted" not in ids(evaluate_intelligence_signals(parsed(), unknown))


def test_intelligence_signals_change_the_band() -> None:
    """A shape-clean message becomes high risk on provider evidence alone."""
    clean_shape = parsed(
        from_address="Alice <alice@example.test>",
        from_display_name="Alice",
        links=[{"url": "https://evil.test/x", "host": "evil.test"}],
    )
    offline = evaluate_signals(clean_shape, [])
    assert build_score_result(offline).risk_band == "low"

    evidence = intel(
        urls={"https://evil.test/x": {"provider": "otx", "pulse_count": 41}},
        registrations={"example.test": {"provider": "rdap", "age_days": 3}},
    )
    combined = [*offline, *evaluate_intelligence_signals(clean_shape, evidence)]
    result = build_score_result(combined)
    assert result.score >= 45
    assert result.risk_band in {"medium", "high", "critical"}


def test_benign_evidence_cannot_drive_the_score_below_zero() -> None:
    evidence = intel(
        domains={
            "example.test": {
                "provider": "otx",
                "pulse_count": 0,
                "validation": ["Whitelisted domain"],
            }
        }
    )
    result = build_score_result(evaluate_intelligence_signals(parsed(), evidence))
    assert result.score == 0
    assert result.risk_band == "low"
