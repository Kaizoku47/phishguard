"""Website threat intelligence collector: gathers evidence, never raises."""

from __future__ import annotations

from typing import Any

import pytest
from app.core.config import Settings
from app.services.analysis import website_intel
from app.services.analysis.intel import IntelligenceUnavailableError
from app.services.analysis.website_intel import collect_website_intelligence
from app.services.analysis.website_url import normalize_website_url


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "PHISHGUARD_OTX_ENABLED": True,
        "PHISHGUARD_VT_URL_ENABLED": True,
        "PHISHGUARD_RDAP_ENABLED": True,
        "PHISHGUARD_DNS_CHECKS_ENABLED": True,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _no_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(website_intel, "_cache_get", lambda key: None)
    monkeypatch.setattr(website_intel, "_cache_put", lambda key, value: None)


def _explode(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("this lookup must not run")


def test_collector_gathers_domain_url_vt_registration_and_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = normalize_website_url("https://secure-login.example.com/login")
    seen: list[str] = []
    monkeypatch.setattr(
        website_intel,
        "lookup_domain",
        lambda domain, settings: seen.append(f"domain:{domain}") or {"pulse_count": 0},
    )
    monkeypatch.setattr(
        website_intel,
        "lookup_url",
        lambda url, settings: seen.append(f"url:{url}") or {"pulse_count": 1},
    )
    monkeypatch.setattr(
        website_intel,
        "lookup_vt_url",
        lambda url, settings: (
            seen.append(f"vt:{url}")
            or {"provider": "virustotal", "found": True, "malicious": 3, "engines_total": 90}
        ),
    )
    monkeypatch.setattr(
        website_intel,
        "lookup_registration",
        lambda domain, settings: seen.append(f"rdap:{domain}") or {"age_days": 12},
    )
    monkeypatch.setattr(
        website_intel,
        "lookup_dns",
        lambda host, settings: seen.append(f"dns:{host}") or {"exists": True},
    )

    result = collect_website_intelligence(target, _settings())

    assert result.domains == {"secure-login.example.com": {"pulse_count": 0}}
    assert result.urls == {target.url: {"pulse_count": 1}}
    assert result.vt_urls == {
        target.url: {"provider": "virustotal", "found": True, "malicious": 3, "engines_total": 90}
    }
    assert result.registrations == {"example.com": {"age_days": 12}}
    assert result.dns == {"secure-login.example.com": {"exists": True}}
    assert result.missing == []
    assert seen[0] == "domain:secure-login.example.com"
    assert "rdap:example.com" in seen
    assert "dns:secure-login.example.com" in seen
    payload = result.as_dict()
    assert payload["vt_urls"][target.url]["malicious"] == 3
    # The collector output is isolated from later mutation of the result.
    payload["domains"].clear()
    assert result.domains


def test_collector_records_missing_evidence_without_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = normalize_website_url("https://secure-login.example.com/login")

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise IntelligenceUnavailableError("provider_timeout")

    for name in (
        "lookup_domain",
        "lookup_url",
        "lookup_vt_url",
        "lookup_registration",
        "lookup_dns",
    ):
        monkeypatch.setattr(website_intel, name, fail)

    result = collect_website_intelligence(target, _settings())

    assert result.domains == {}
    assert result.urls == {}
    assert result.vt_urls == {}
    assert result.registrations == {}
    assert result.dns == {}
    targets = {item["target"] for item in result.missing}
    assert targets == {
        "otx:domains:secure-login.example.com",
        f"otx:urls:{target.url}",
        f"virustotal:vt_urls:{target.url}",
        "rdap:registrations:example.com",
        "dns:host:secure-login.example.com",
    }
    assert all(item["reason"] == "provider_timeout" for item in result.missing)


def test_unexpected_provider_error_is_recorded_as_provider_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = normalize_website_url("https://secure-login.example.com/")

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("broken payload")

    monkeypatch.setattr(website_intel, "lookup_domain", broken)
    monkeypatch.setattr(website_intel, "lookup_url", lambda url, settings: {"pulse_count": 0})
    monkeypatch.setattr(
        website_intel,
        "lookup_vt_url",
        lambda url, settings: {"provider": "virustotal", "found": False},
    )
    monkeypatch.setattr(website_intel, "lookup_registration", lambda d, s: {"age_days": 1})
    monkeypatch.setattr(website_intel, "lookup_dns", lambda h, s: {"exists": True})

    result = collect_website_intelligence(target, _settings())

    assert result.missing == [
        {"target": "otx:domains:secure-login.example.com", "reason": "provider_error"}
    ]


def test_ip_literal_skips_domain_registration_and_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = normalize_website_url("http://93.184.216.34/login")
    for name in ("lookup_domain", "lookup_registration", "lookup_dns"):
        monkeypatch.setattr(website_intel, name, _explode)
    monkeypatch.setattr(website_intel, "lookup_url", lambda url, settings: {"pulse_count": 0})
    monkeypatch.setattr(
        website_intel,
        "lookup_vt_url",
        lambda url, settings: {"provider": "virustotal", "found": False},
    )

    result = collect_website_intelligence(target, _settings())

    assert result.domains == {}
    assert result.registrations == {}
    assert result.dns == {}
    assert result.urls == {target.url: {"pulse_count": 0}}
    assert target.url in result.vt_urls
    assert result.missing == []


def test_disabled_switches_skip_every_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    target = normalize_website_url("https://secure-login.example.com/login")
    for name in (
        "lookup_domain",
        "lookup_url",
        "lookup_vt_url",
        "lookup_registration",
        "lookup_dns",
    ):
        monkeypatch.setattr(website_intel, name, _explode)

    result = collect_website_intelligence(
        target,
        _settings(
            PHISHGUARD_OTX_ENABLED=False,
            PHISHGUARD_VT_URL_ENABLED=False,
            PHISHGUARD_RDAP_ENABLED=False,
            PHISHGUARD_DNS_CHECKS_ENABLED=False,
        ),
    )

    assert result.as_dict() == {
        "domains": {},
        "urls": {},
        "vt_urls": {},
        "registrations": {},
        "dns": {},
        "missing": [],
    }
