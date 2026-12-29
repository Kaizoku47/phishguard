"""Deterministic URL signals and scoring for the website scanner."""

from __future__ import annotations

import socket

from app.services.analysis.signals import DEFAULT_CATEGORY, SIGNAL_CATEGORY
from app.services.analysis.website_fetch import PageEvidence
from app.services.analysis.website_score import (
    WEBSITE_ENGINE_VERSION,
    WEBSITE_SIGNAL_WEIGHTS,
    build_website_score_result,
    score_website_signals,
)
from app.services.analysis.website_signals import (
    VT_URL_DETECTION_THRESHOLD,
    evaluate_website_corroboration,
    evaluate_website_intelligence_signals,
    evaluate_website_page_signals,
    evaluate_website_signals,
)
from app.services.analysis.website_url import normalize_website_url

EXPECTED_WEIGHTS = {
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
    "image_brand_impersonation": 15,
    "image_credential_request": 15,
    "image_payment_request": 12,
    "image_security_alert": 10,
    "image_suspicious_instruction": 10,
    "tls_cert_new": 12,
    "tls_hostname_mismatch": 20,
    "url_reputation_hit": 20,
    "vt_url_reputation_hit": 20,
    "newly_registered_domain": 25,
    "recently_registered_domain": 12,
    "domain_nxdomain": 10,
    "domain_no_mail_records": 5,
    "free_hosting_platform": 10,
    "random_domain_label": 8,
    "corroborated_website_risk": 8,
    "benign_domain_whitelisted": -20,
}


def ids(url: str) -> set[str]:
    return {signal.id for signal in evaluate_website_signals(normalize_website_url(url))}


def test_weights_are_central_and_match_the_table() -> None:
    assert WEBSITE_SIGNAL_WEIGHTS == EXPECTED_WEIGHTS


def test_every_weighted_website_signal_has_a_category() -> None:
    unfiled = set(WEBSITE_SIGNAL_WEIGHTS) - set(SIGNAL_CATEGORY)
    assert not unfiled, f"website signals missing from SIGNAL_CATEGORY: {sorted(unfiled)}"
    for signal_id in WEBSITE_SIGNAL_WEIGHTS:
        assert SIGNAL_CATEGORY[signal_id] != DEFAULT_CATEGORY


def test_website_only_lists_extend_brands_tlds_shorteners_and_downloads() -> None:
    download = ids("https://dhl-parcel-login.top/file.hta")
    assert "lookalike_domain" in download
    assert "suspicious_tld" in download
    assert "url_suspicious_download" in download
    assert "url_shortener" in ids("https://t.ly/abc")


def test_website_only_free_hosting_suffix_is_scored() -> None:
    target = normalize_website_url("https://site.webflow.io/login")
    result = evaluate_website_intelligence_signals(target, {})
    assert "free_hosting_platform" in {signal.id for signal in result}


def test_clean_https_brand_url_has_no_signals() -> None:
    assert ids("https://www.google.com/search?q=hello") == set()


def test_url_ip_literal() -> None:
    assert "url_ip_literal" in ids("http://93.184.216.34/login")


def test_punycode_host() -> None:
    assert "punycode_host" in ids("https://xn--pypal-4ve.com/")
    assert "punycode_host" in ids("https://exämple.com/")


def test_userinfo_in_url() -> None:
    assert "userinfo_in_url" in ids("https://user:secret@example.com/")


def test_http_scheme() -> None:
    assert "http_scheme" in ids("http://example.com/")
    assert "http_scheme" not in ids("https://example.com/")


def test_unusual_port() -> None:
    assert "unusual_port" in ids("https://example.com:8443/")
    assert "unusual_port" not in ids("https://example.com:443/")


def test_suspicious_tld() -> None:
    assert "suspicious_tld" in ids("https://example.top/")


def test_url_shortener() -> None:
    assert "url_shortener" in ids("https://bit.ly/abc")


def test_deceptive_domain_keyword() -> None:
    assert "deceptive_domain_keyword" in ids("https://secure-login-verify.xyz/")


def test_url_credential_path() -> None:
    assert "url_credential_path" in ids("https://example.com/account/login")
    # A real brand domain is not a lure.
    assert "url_credential_path" not in ids("https://microsoft.com/login")


def test_lookalike_domain_by_brand_word_and_edit_distance() -> None:
    assert "lookalike_domain" in ids("https://microsoft-login.evil.example/")
    assert "lookalike_domain" in ids("https://paypa1.com/")
    assert "lookalike_domain" in ids("https://g00gle.com/")
    assert "lookalike_domain" in ids("https://mygooglelogin.com/")
    assert "lookalike_domain" not in ids("https://login.microsoft.com/")
    assert "lookalike_domain" not in ids("https://example.com/")


def test_lookalike_mixed_script_host() -> None:
    assert "lookalike_mixed_script" in ids("https://xn--pypal-4ve.com/")
    assert "lookalike_mixed_script" not in ids("https://exämple.com/")
    assert "lookalike_mixed_script" not in ids("https://google.com/")


def test_url_encoded_trick() -> None:
    assert "url_encoded_trick" in ids("https://example.com/a%2fb?x=1")
    assert "url_encoded_trick" in ids("https://example.com/%252e%252e/")
    assert "url_encoded_trick" not in ids("https://example.com/a%20b")


def test_url_open_redirect_parameter() -> None:
    assert "url_open_redirect_parameter" in ids("https://example.com/go?next=https://evil.test/")
    assert "url_open_redirect_parameter" in ids("https://example.com/go?url=//evil.test/")
    assert "url_open_redirect_parameter" not in ids("https://example.com/go?next=/local")


def test_url_suspicious_download() -> None:
    assert "url_suspicious_download" in ids("https://example.com/invoice.zip")
    assert "url_suspicious_download" in ids("https://example.com/setup.exe")
    assert "url_suspicious_download" not in ids("https://example.com/invoice")


def test_many_subdomains() -> None:
    assert "many_subdomains" in ids("https://a.b.c.example.com/")
    assert "many_subdomains" not in ids("https://a.b.example.com/")


def test_long_url() -> None:
    assert "long_url" in ids("https://example.com/" + "a" * 130)
    assert "long_url" not in ids("https://example.com/ok")


def test_evaluation_is_deterministic() -> None:
    target = normalize_website_url("http://user:pw@bit.ly/login/verify?x=1")
    first = [signal.as_dict() for signal in evaluate_website_signals(target)]
    second = [signal.as_dict() for signal in evaluate_website_signals(target)]
    assert first == second


def test_scoring_sums_evaluated_signals_and_uses_the_same_bands() -> None:
    target = normalize_website_url("http://bit.ly/login")
    signals = evaluate_website_signals(target)
    # http_scheme 8 + url_shortener 12 + url_credential_path 15 = 35.
    assert score_website_signals(signals) == 35
    result = build_website_score_result(signals)
    assert result.score == 35
    assert result.risk_band == "medium"
    assert result.engine_version == WEBSITE_ENGINE_VERSION


def test_evaluation_opens_no_socket(monkeypatch) -> None:
    def fail(*args, **kwargs):
        raise AssertionError("website signal evaluation must not use the network")

    monkeypatch.setattr(socket, "socket", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    target = normalize_website_url("https://paypa1.com/account/login")
    assert evaluate_website_signals(target)


def _page_ids(url: str, **page_overrides: object) -> set[str]:
    values: dict[str, object] = {
        "fetched": True,
        "final_url": url,
        "title": "",
        "text_excerpt": "",
        "has_password_field": False,
        "form_count": 1,
        "form_actions": (),
        "meta_refresh": False,
        "redirect_count": 0,
        "hidden_field_count": 0,
        "has_password_get_form": False,
        "external_script_count": 0,
        "iframe_count": 0,
        "tls_issuer": "",
        "tls_cert_age_days": None,
        "tls_hostname_mismatch": False,
    }
    values.update(page_overrides)
    return {
        signal.id
        for signal in evaluate_website_page_signals(
            normalize_website_url(url),
            PageEvidence(**values),  # type: ignore[arg-type]
        )
    }


def test_page_signals_need_a_fetched_page() -> None:
    target = normalize_website_url("https://secure-login.example.com/login")
    page = PageEvidence(fetched=False, error="connection_failed")
    assert evaluate_website_page_signals(target, page) == []


def test_page_login_form_signal() -> None:
    url = "https://secure-login.example.com/login"
    assert "page_login_form" in _page_ids(url, has_password_field=True)
    assert "page_login_form" not in _page_ids(url, has_password_field=False)
    # A known brand domain is skipped to reduce false positives.
    assert "page_login_form" not in _page_ids("https://paypal.com/signin", has_password_field=True)


def test_page_external_form_action_signal() -> None:
    url = "https://secure-login.example.com/login"
    external = _page_ids(url, form_actions=("https://collector.evil.test/post",))
    relative = _page_ids(url, form_actions=("/submit",))
    same_domain = _page_ids(url, form_actions=("https://www.example.com/post",))
    assert "page_external_form_action" in external
    assert "page_external_form_action" not in relative
    assert "page_external_form_action" not in same_domain


def test_page_meta_refresh_signal() -> None:
    url = "https://secure-login.example.com/login"
    assert "page_meta_refresh" in _page_ids(url, meta_refresh=True)
    assert "page_meta_refresh" not in _page_ids(url, meta_refresh=False)


def test_page_brand_claim_mismatch_signal() -> None:
    url = "https://secure-login.example.com/login"
    claimed = _page_ids(url, title="PayPal Login", text_excerpt="Sign in")
    clean = _page_ids(url, title="Welcome", text_excerpt="Sign in to your account")
    assert "page_brand_claim_mismatch" in claimed
    assert "page_brand_claim_mismatch" not in clean
    # A brand domain may name itself.
    assert "page_brand_claim_mismatch" not in _page_ids(
        "https://paypal.com/signin", title="PayPal Login"
    )


def test_page_signals_accept_a_plain_dict() -> None:
    target = normalize_website_url("https://secure-login.example.com/login")
    signals = evaluate_website_page_signals(target, {"fetched": True, "has_password_field": True})
    assert [signal.id for signal in signals] == ["page_login_form"]


def test_page_hidden_fields_password_get_and_external_resources() -> None:
    url = "https://secure-login.example.com/login"
    assert "page_hidden_form_fields" in _page_ids(url, hidden_field_count=3)
    assert "page_hidden_form_fields" not in _page_ids(url, hidden_field_count=2)
    assert "page_password_form_get" in _page_ids(url, has_password_get_form=True)
    assert "page_password_form_get" not in _page_ids(url, has_password_get_form=False)
    many = _page_ids(url, external_script_count=3, iframe_count=2)
    few = _page_ids(url, external_script_count=2, iframe_count=2)
    assert "page_many_external_scripts_frames" in many
    assert "page_many_external_scripts_frames" not in few


def test_page_redirect_signals() -> None:
    url = "https://secure-login.example.com/login"
    cross = _page_ids(url, final_url="https://other.example/login")
    assert "page_redirect_cross_domain" in cross
    assert "page_redirect_cross_domain" not in _page_ids(url)
    to_ip = _page_ids(url, final_url="https://93.184.216.34/login")
    assert "page_redirect_to_ip" in to_ip
    short = _page_ids(url, final_url="https://bit.ly/abc")
    assert "page_redirect_shortener" in short


def test_page_tls_signals() -> None:
    url = "https://secure-login.example.com/login"
    assert "tls_cert_new" in _page_ids(url, tls_cert_age_days=10)
    assert "tls_cert_new" not in _page_ids(url, tls_cert_age_days=100)
    assert "tls_hostname_mismatch" in _page_ids(url, tls_hostname_mismatch=True)
    assert "tls_hostname_mismatch" not in _page_ids(url, tls_hostname_mismatch=False)


def _intel_ids(url: str, intelligence: dict[str, object]) -> set[str]:
    return {
        signal.id
        for signal in evaluate_website_intelligence_signals(
            normalize_website_url(url), intelligence
        )
    }


def test_url_reputation_signal_needs_a_pulse() -> None:
    url = "https://secure-login.example.com/login"
    assert "url_reputation_hit" in _intel_ids(url, {"urls": {url: {"pulse_count": 2}}})
    assert "url_reputation_hit" not in _intel_ids(url, {"urls": {url: {"pulse_count": 0}}})
    assert "url_reputation_hit" not in _intel_ids(url, {"urls": {}})


def test_vt_url_signal_needs_the_threshold() -> None:
    url = "https://secure-login.example.com/login"
    assert VT_URL_DETECTION_THRESHOLD == 2
    below = {"vt_urls": {url: {"found": True, "malicious": 1, "engines_total": 90}}}
    hit = {"vt_urls": {url: {"found": True, "malicious": 2, "engines_total": 90}}}
    absent = {"vt_urls": {url: {"provider": "virustotal", "found": False}}}
    assert "vt_url_reputation_hit" not in _intel_ids(url, below)
    assert "vt_url_reputation_hit" in _intel_ids(url, hit)
    assert "vt_url_reputation_hit" not in _intel_ids(url, absent)


def test_domain_registration_and_nxdomain_signals() -> None:
    url = "https://secure-login.example.com/login"
    new = {"registrations": {"example.com": {"age_days": 10}}}
    recent = {"registrations": {"example.com": {"age_days": 60}}}
    old = {"registrations": {"example.com": {"age_days": 400}}}
    assert "newly_registered_domain" in _intel_ids(url, new)
    assert "recently_registered_domain" in _intel_ids(url, recent)
    assert not (_intel_ids(url, old) & {"newly_registered_domain", "recently_registered_domain"})
    ip_url = "http://93.184.216.34/login"
    assert "newly_registered_domain" not in _intel_ids(ip_url, new)
    assert "domain_nxdomain" in _intel_ids(
        url, {"dns": {"secure-login.example.com": {"exists": False}}}
    )
    assert "domain_nxdomain" not in _intel_ids(
        url, {"dns": {"secure-login.example.com": {"exists": True}}}
    )


def test_benign_domain_whitelist_marker_is_a_negative_signal() -> None:
    target = normalize_website_url("https://secure-login.example.com/login")
    intelligence = {"domains": {"secure-login.example.com": {"validation": ["Whitelisted"]}}}
    signals = evaluate_website_intelligence_signals(target, intelligence)
    assert [signal.id for signal in signals] == ["benign_domain_whitelisted"]
    assert signals[0].contribution == -20
    assert signals[0].severity == "none"
    assert "benign_domain_whitelisted" not in _intel_ids("http://93.184.216.34/login", intelligence)


def test_domain_no_mail_records_free_hosting_and_random_label() -> None:
    url = "https://secure-login.example.com/login"
    no_mx = {"dns": {"secure-login.example.com": {"exists": True, "mail_exchangers": []}}}
    has_mx = {
        "dns": {
            "secure-login.example.com": {
                "exists": True,
                "mail_exchangers": ["mx.example.com"],
            }
        }
    }
    assert "domain_no_mail_records" in _intel_ids(url, no_mx)
    assert "domain_no_mail_records" not in _intel_ids(url, has_mx)
    assert "domain_no_mail_records" not in _intel_ids(
        url, {"dns": {"secure-login.example.com": {"exists": True}}}
    )
    assert "free_hosting_platform" in _intel_ids("https://evil.wixsite.com/login", {})
    assert "free_hosting_platform" not in _intel_ids("https://example.com/", {})
    assert "random_domain_label" in _intel_ids("https://a8f3kd92xz.com/", {})
    assert "random_domain_label" not in _intel_ids("https://example.com/", {})
    assert "random_domain_label" not in _intel_ids("https://mysecurelogin2026.com/", {})


def test_new_static_rules_require_their_context() -> None:
    url = "https://secure-login.example.com/login"
    assert "page_hidden_login_form" not in _page_ids(url, hidden_auth_form=True)
    assert "page_hidden_login_form" in _page_ids(
        url,
        hidden_auth_form=True,
        has_password_field=True,
        password_field_count=1,
    )
    assert "page_script_obfuscation" not in _page_ids(url, js_obfuscation_count=1)
    assert "page_script_obfuscation" in _page_ids(url, js_obfuscation_count=2)
    assert "page_script_obfuscation" in _page_ids(url, js_decoded_url_count=1)
    assert "page_script_dynamic_loading" not in _page_ids(url, js_dynamic_script_count=2)
    assert "page_script_dynamic_loading" in _page_ids(url, js_dynamic_external_script_count=1)
    assert "page_script_redirect" not in _page_ids(url, js_redirect_count=1)
    assert "page_script_redirect" in _page_ids(url, js_external_redirect_count=1)
    assert "page_script_credential_collection" in _page_ids(url, js_credential_collection=True)
    assert "page_external_iframe" in _page_ids(url, external_iframe_count=1)
    assert "page_suspicious_event_handler" in _page_ids(url, suspicious_event_handler_count=1)


def test_new_static_rules_respect_benign_and_whitelist_context() -> None:
    url = "https://secure-login.example.com/login"
    brand = "https://paypal.com/login"
    assert "page_hidden_login_form" not in _page_ids(
        brand, hidden_auth_form=True, has_password_field=True
    )
    assert "page_css_deceptive_content" not in _page_ids(
        url,
        hidden_auth_form=True,
        css_overlay_rule_count=1,
        css_hidden_rule_count=1,
        hidden_element_count=1,
    )
    assert "page_css_deceptive_content" in _page_ids(
        url, css_overlay_rule_count=1, css_hidden_rule_count=1, hidden_element_count=1
    )
    assert "page_embedded_suspicious_url" not in _page_ids(
        url, extracted_urls=("https://docs.example.org/help",)
    )
    assert "page_embedded_suspicious_url" in _page_ids(url, extracted_urls=("https://bit.ly/abc",))
    assert "page_brand_external_resources" not in _page_ids(
        url, title="PayPal", external_resource_domains=("other.test",)
    )
    assert "page_brand_external_resources" in _page_ids(
        url,
        title="PayPal",
        external_resource_domains=("other.test", "third.test"),
    )


def test_corroboration_fires_when_independent_groups_agree() -> None:
    target = normalize_website_url("https://paypa1.com/account/login")
    url_signals = evaluate_website_signals(target)
    page = PageEvidence(
        fetched=True,
        final_url=target.url,
        has_password_field=True,
        hidden_field_count=0,
        has_password_get_form=False,
        external_script_count=0,
        iframe_count=0,
        tls_hostname_mismatch=False,
    )
    page_signals = evaluate_website_page_signals(target, page)
    combo = evaluate_website_corroboration([*url_signals, *page_signals])
    assert [signal.id for signal in combo] == ["corroborated_website_risk"]
    # URL-only findings do not trigger the cross-group bonus.
    assert evaluate_website_corroboration(url_signals) == []


def test_corroboration_is_skipped_for_a_whitelisted_domain() -> None:
    target = normalize_website_url("https://paypa1.com/account/login")
    signals = [*evaluate_website_signals(target)]
    page = PageEvidence(fetched=True, final_url=target.url, has_password_field=True)
    signals.extend(evaluate_website_page_signals(target, page))
    whitelisted = evaluate_website_intelligence_signals(
        target, {"domains": {"paypa1.com": {"validation": ["Whitelisted"]}}}
    )
    assert evaluate_website_corroboration([*signals, *whitelisted]) == []
