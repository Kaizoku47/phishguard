"""Every reason code the application can store must read as plain language."""

from __future__ import annotations

from app.services.analysis.reasons import (
    REASON_EXPLANATIONS,
    UNKNOWN,
    explain,
    reason_label,
    reason_text,
)

# Codes emitted by the intelligence layer (snake_case) and the AI agent (prose).
INTEL_CODES = {
    "api_key_not_configured",
    "invalid_api_key",
    "unauthorized",
    "invalid_indicator",
    "lookup_limit_reached",
    "not_found",
    "provider_http_error",
    "rdap_not_supported",
    "no_registration_event",
    "provider_rate_limited",
    "provider_timeout",
    "provider_connection_failed",
    "provider_server_error",
    "provider_error",
    "malformed_response",
    "response_too_large",
    "dns_resolution_failed",
    "unsafe_dns_answer",
    "redirect_refused",
    "tls_failure",
}

AGENT_CODES = {
    "no AI agent configured",
    "provider error",
    "provider timeout",
    "quota exceeded",
    "step budget exhausted",
    "provider returned an unusable response",
}


def test_every_known_code_has_an_explanation() -> None:
    missing = (INTEL_CODES | AGENT_CODES) - set(REASON_EXPLANATIONS)
    assert not missing, f"reason codes without plain-language text: {sorted(missing)}"


def test_explanations_are_readable_and_never_raw_codes() -> None:
    for code, explanation in REASON_EXPLANATIONS.items():
        assert explanation.label and explanation.label.strip()
        assert explanation.detail and explanation.detail.strip()
        # A label must not be the machine code wearing a nicer hat.
        assert explanation.label != code
        assert "_" not in explanation.label, f"label looks like a code: {code}"
        assert explanation.detail.endswith(".") or explanation.detail.endswith(")")
        assert len(explanation.detail) >= 40, f"detail too terse: {code}"


def test_unknown_code_falls_back_without_claiming_an_outage() -> None:
    explanation = explain("some_future_code")
    assert explanation is UNKNOWN
    assert "down" not in explanation.detail.lower()
    assert "missing" in explanation.detail.lower()


def test_missing_code_is_handled() -> None:
    assert explain(None) is UNKNOWN
    assert explain("") is UNKNOWN


def test_reason_helpers_return_label_and_text() -> None:
    assert reason_label("rdap_not_supported") == "No registry for this TLD"
    assert reason_text("rdap_not_supported").startswith("The domain's top-level domain")
    # Unknown codes stay honest rather than inventing a cause.
    assert reason_label("nope") == UNKNOWN.label
    assert reason_text("nope") == UNKNOWN.detail


def test_single_indicator_failure_is_not_described_as_an_outage() -> None:
    """A per-indicator result must not read like the whole provider is down."""
    for code in ("provider_http_error", "not_found", "rdap_not_supported"):
        detail = explain(code).detail.lower()
        assert "down" not in detail
        assert "outage" not in detail
