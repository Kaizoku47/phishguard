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
    hashes: dict[str, Any] | None = None,
    vt_hashes: dict[str, Any] | None = None,
) -> IntelligenceResult:
    return IntelligenceResult(
        domains=domains or {},
        urls=urls or {},
        registrations=registrations or {},
        hashes=hashes or {},
        vt_hashes=vt_hashes or {},
    )


def attachment(sha256: str | None, filename: str | None = "invoice.pdf") -> SimpleNamespace:
    return SimpleNamespace(sha256=sha256, filename=filename)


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


def test_attachment_hash_hit_fires_only_on_positive_pulse_count() -> None:
    digest = "a" * 64
    hit = intel(hashes={digest: {"provider": "otx", "reputation": 0, "pulse_count": 12}})
    signals = evaluate_intelligence_signals(parsed(), hit, [attachment(digest, "invoice.pdf")])
    fired = ids(signals)
    assert fired["attachment_hash_reputation_hit"] == 20
    reason = next(s.reason for s in signals if s.id == "attachment_hash_reputation_hit")
    assert "invoice.pdf" in reason
    assert "not a malware verdict" in reason

    # Zero pulses is not a benign verdict, so it awards nothing and says nothing.
    clean = intel(hashes={digest: {"provider": "otx", "reputation": 0, "pulse_count": 0}})
    assert "attachment_hash_reputation_hit" not in ids(
        evaluate_intelligence_signals(parsed(), clean, [attachment(digest)])
    )

    # An absent entry (failed lookup) and a digest that was never recorded both
    # contribute nothing, so a decode failure cannot invent a hit.
    assert evaluate_intelligence_signals(parsed(), intel(), [attachment(digest)]) == []
    assert (
        evaluate_intelligence_signals(
            parsed(), hit, [attachment("b" * 64, "other.pdf"), attachment(None)]
        )
        == []
    )


def test_attachment_hash_hit_is_one_deterministic_signal() -> None:
    first, second = "a" * 64, "b" * 64
    evidence = intel(
        hashes={
            first: {"provider": "otx", "reputation": 0, "pulse_count": 3},
            second: {"provider": "otx", "reputation": 0, "pulse_count": 9},
        }
    )
    forwards = evaluate_intelligence_signals(
        parsed(), evidence, [attachment(second, "z.pdf"), attachment(first, "a.pdf")]
    )
    backwards = evaluate_intelligence_signals(
        parsed(), evidence, [attachment(first, "a.pdf"), attachment(second, "z.pdf")]
    )
    assert [s.as_dict() for s in forwards] == [s.as_dict() for s in backwards]
    reasons = [s.reason for s in forwards if s.id == "attachment_hash_reputation_hit"]
    assert len(reasons) == 1
    assert "1 other attachment(s) in this message also matched" in reasons[0]
    # The lower digest wins, so the reported file does not depend on read order.
    assert "a.pdf" in reasons[0]


def vt_entry(
    malicious: int | None = 12, engines_total: int | None = 71, **overrides: Any
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "provider": "virustotal",
        "found": True,
        "malicious": malicious,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "engines_total": engines_total,
        "first_submission_at": "2025-12-06T00:00:00Z",
        "times_submitted": 42,
        "suggested_threat_label": "trojan.invoice",
    }
    entry.update(overrides)
    return entry


def test_vt_consensus_fires_at_the_threshold_only() -> None:
    digest = "a" * 64
    fired = ids(
        evaluate_intelligence_signals(
            parsed(), intel(vt_hashes={digest: vt_entry()}), [attachment(digest)]
        )
    )
    assert fired["attachment_hash_reputation_hit"] == 20

    for below in (0, 1, 4):
        assert "attachment_hash_reputation_hit" not in ids(
            evaluate_intelligence_signals(
                parsed(),
                intel(vt_hashes={digest: vt_entry(malicious=below)}),
                [attachment(digest)],
            )
        )
    # Exactly the threshold scores: five is the lowest count that is evidence
    # rather than adware noise.
    assert "attachment_hash_reputation_hit" in ids(
        evaluate_intelligence_signals(
            parsed(),
            intel(vt_hashes={digest: vt_entry(malicious=5)}),
            [attachment(digest)],
        )
    )


def test_vt_absence_and_zero_engines_are_not_clean_verdicts() -> None:
    digest = "a" * 64
    for entry in (
        {"provider": "virustotal", "found": False},
        vt_entry(engines_total=0, malicious=0),
        vt_entry(engines_total=None, malicious=9),
        vt_entry(malicious=None),
    ):
        assert "attachment_hash_reputation_hit" not in ids(
            evaluate_intelligence_signals(
                parsed(), intel(vt_hashes={digest: entry}), [attachment(digest)]
            )
        )


def test_vt_reason_states_engines_first_seen_and_never_uploaded() -> None:
    digest = "a" * 64
    signals = evaluate_intelligence_signals(
        parsed(), intel(vt_hashes={digest: vt_entry()}), [attachment(digest, "invoice.pdf")]
    )
    reason = next(s.reason for s in signals if s.id == "attachment_hash_reputation_hit")
    assert "12 of 71 engines flagged its digest" in reason
    assert "2025-12-06" in reason
    assert "never" not in reason  # no "never scanned" claim; the file is not sent
    assert "not opened, executed or uploaded" in reason
    assert "trojan.invoice" in reason
    assert "not a malware verdict" in reason


def test_vt_and_otx_together_are_one_signal_with_both_facts() -> None:
    digest = "a" * 64
    evidence = intel(
        hashes={digest: {"provider": "otx", "pulse_count": 50}},
        vt_hashes={digest: vt_entry()},
    )
    signals = evaluate_intelligence_signals(parsed(), evidence, [attachment(digest)])
    hits = [s for s in signals if s.id == "attachment_hash_reputation_hit"]
    assert len(hits) == 1
    assert hits[0].contribution == 20
    # Engine consensus is named first because it is the stronger evidence.
    assert "12 of 71 engines" in hits[0].reason
    assert "50 threat-intelligence pulse(s)" in hits[0].reason


def test_attachment_hash_digest_match_is_case_insensitive() -> None:
    digest = "A" * 64
    evidence = intel(hashes={digest.lower(): {"provider": "otx", "pulse_count": 5}})
    signals = evaluate_intelligence_signals(parsed(), evidence, [attachment(digest)])
    assert "attachment_hash_reputation_hit" in ids(signals)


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
