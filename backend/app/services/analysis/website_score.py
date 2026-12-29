"""Deterministic scoring for the website scanner.

All website signal weights live in :data:`WEBSITE_SIGNAL_WEIGHTS`. The score
uses the same 0-100 scale and band ranges as the email engine, so a report
reader compares both scanners on one scale. Pure module: no network, database,
filesystem or model access.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.services.analysis.score import clamp_score, risk_band
from app.services.analysis.signals import Signal

WEBSITE_ENGINE_VERSION = "1.0.0"

# Fixed URL and domain weights. Intelligence-backed ids are declared here now so
# the single weight table never drifts from the signal code that reads it.
WEBSITE_SIGNAL_WEIGHTS: dict[str, int] = {
    # URL shape and host heuristics.
    "url_ip_literal": 15,
    "punycode_host": 15,
    "userinfo_in_url": 15,
    "url_credential_path": 15,
    "lookalike_domain": 18,
    "url_shortener": 12,
    "deceptive_domain_keyword": 12,
    "suspicious_tld": 8,
    "many_subdomains": 8,
    "unusual_port": 8,
    "http_scheme": 8,
    "long_url": 5,
    "lookalike_mixed_script": 15,
    "url_encoded_trick": 10,
    "url_open_redirect_parameter": 12,
    "url_suspicious_download": 12,
    # Page-content signals (only when the hardened fetch is enabled).
    "page_login_form": 15,
    "page_external_form_action": 18,
    "page_meta_refresh": 12,
    "page_brand_claim_mismatch": 18,
    "page_hidden_form_fields": 8,
    "page_password_form_get": 15,
    "page_many_external_scripts_frames": 10,
    "page_redirect_cross_domain": 15,
    "page_redirect_to_ip": 15,
    "page_redirect_shortener": 12,
    # Static HTML, CSS and JavaScript text analysis (never executed).
    "page_hidden_login_form": 15,
    "page_external_iframe": 8,
    "page_suspicious_event_handler": 8,
    "page_script_obfuscation": 12,
    "page_script_dynamic_loading": 8,
    "page_script_redirect": 10,
    "page_script_credential_collection": 15,
    "page_embedded_suspicious_url": 10,
    "page_brand_external_resources": 8,
    "page_css_deceptive_content": 8,
    # Image intelligence (OCR and visual observations; zero when unavailable).
    "image_brand_impersonation": 15,
    "image_credential_request": 15,
    "image_payment_request": 12,
    "image_security_alert": 10,
    "image_suspicious_instruction": 10,
    "tls_cert_new": 12,
    "tls_hostname_mismatch": 20,
    # Provider evidence and domain details.
    "url_reputation_hit": 20,
    "vt_url_reputation_hit": 20,
    "newly_registered_domain": 25,
    "recently_registered_domain": 12,
    "domain_nxdomain": 10,
    "domain_no_mail_records": 5,
    "free_hosting_platform": 10,
    "random_domain_label": 8,
    # Corroboration bonus when independent rule groups agree.
    "corroborated_website_risk": 8,
    # Benign markers can cancel false positives.
    "benign_domain_whitelisted": -20,
}


@dataclass(frozen=True, slots=True)
class WebsiteScoreResult:
    """The authoritative deterministic result for one website scan."""

    score: int
    risk_band: str
    signals: list[dict[str, object]]
    engine_version: str = WEBSITE_ENGINE_VERSION


def score_website_signals(signals: Iterable[Signal]) -> int:
    """Sum evaluated website signal contributions, clamped to 0-100."""
    total = 0
    for signal in signals:
        if signal.evaluated:
            total += signal.contribution
    return clamp_score(total)


def build_website_score_result(signals: Iterable[Signal]) -> WebsiteScoreResult:
    """Build a deterministic score result from evaluated website signals."""
    materialized = list(signals)
    score = score_website_signals(materialized)
    return WebsiteScoreResult(
        score=score,
        risk_band=risk_band(score),
        signals=[signal.as_dict() for signal in materialized],
        engine_version=WEBSITE_ENGINE_VERSION,
    )


__all__ = [
    "WEBSITE_ENGINE_VERSION",
    "WEBSITE_SIGNAL_WEIGHTS",
    "WebsiteScoreResult",
    "build_website_score_result",
    "score_website_signals",
]
