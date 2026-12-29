"""Threat intelligence for one website URL.

Uses the same pinned, capped, redirect-refusing client as the email scanner.
No connection is made to the submitted URL here: the host and URL go to OTX,
RDAP and the DNS-over-HTTPS resolver only. VirusTotal receives the URL only
for an existing-report lookup when its separate switch is on.

Provider failures are recorded as missing evidence and never raised.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from app.core.config import Settings
from app.services.analysis.intel import (
    IntelligenceUnavailableError,
    _cache_get,
    _cache_key,
    _cache_put,
    _missing,
    lookup_dns,
    lookup_domain,
    lookup_registration,
    lookup_url,
    lookup_vt_url,
)
from app.services.analysis.signals import registrable_domain
from app.services.analysis.website_url import WebsiteTarget, host_for_intel

RDAP_MAX_LOOKUPS = 1


@dataclass(frozen=True, slots=True)
class WebsiteIntelligenceResult:
    """Supplementary provider data for one website scan."""

    domains: dict[str, dict[str, Any]] = field(default_factory=dict)
    urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    vt_urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    registrations: dict[str, dict[str, Any]] = field(default_factory=dict)
    dns: dict[str, dict[str, Any]] = field(default_factory=dict)
    missing: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "domains": deepcopy(self.domains),
            "urls": deepcopy(self.urls),
            "vt_urls": deepcopy(self.vt_urls),
            "registrations": deepcopy(self.registrations),
            "dns": deepcopy(self.dns),
            "missing": list(self.missing),
        }


def _record_missing(result: WebsiteIntelligenceResult, target: str, exc: Exception) -> None:
    if isinstance(exc, IntelligenceUnavailableError):
        result.missing.append(_missing(target, exc.reason))
    else:
        result.missing.append(_missing(target, "provider_error"))


def collect_website_intelligence(
    target: WebsiteTarget,
    settings: Settings,
) -> WebsiteIntelligenceResult:
    """Collect provider evidence for one normalized URL without visiting it."""
    result = WebsiteIntelligenceResult()
    domain = host_for_intel(target)

    if getattr(settings, "otx_enabled", True):
        if domain:
            try:
                result.domains[domain] = lookup_domain(domain, settings)
            except (IntelligenceUnavailableError, OSError, ValueError, KeyError, TypeError) as exc:
                _record_missing(result, f"otx:domains:{domain}", exc)
        try:
            result.urls[target.url] = lookup_url(target.url, settings)
        except (IntelligenceUnavailableError, OSError, ValueError, KeyError, TypeError) as exc:
            _record_missing(result, f"otx:urls:{target.url[:200]}", exc)

    if getattr(settings, "vt_url_enabled", True):
        try:
            result.vt_urls[target.url] = lookup_vt_url(target.url, settings)
        except (IntelligenceUnavailableError, OSError, ValueError, KeyError, TypeError) as exc:
            _record_missing(result, f"virustotal:vt_urls:{target.url[:200]}", exc)

    if not domain:
        return result

    registrable = registrable_domain(domain)
    if registrable and getattr(settings, "rdap_enabled", True):
        cache_key = _cache_key("registration", registrable)
        cached = _cache_get(cache_key)
        if cached is not None:
            result.registrations[registrable] = cached
        else:
            try:
                value = lookup_registration(registrable, settings)
            except (IntelligenceUnavailableError, OSError, ValueError, KeyError, TypeError) as exc:
                _record_missing(result, f"rdap:registrations:{registrable}", exc)
            else:
                _cache_put(cache_key, value)
                result.registrations[registrable] = value

    if getattr(settings, "dns_checks_enabled", True):
        cache_key = _cache_key("dns", domain)
        cached = _cache_get(cache_key)
        if cached is not None:
            result.dns[domain] = cached
        else:
            try:
                value = lookup_dns(domain, settings)
            except (IntelligenceUnavailableError, OSError, ValueError, KeyError, TypeError) as exc:
                _record_missing(result, f"dns:host:{domain}", exc)
            else:
                _cache_put(cache_key, value)
                result.dns[domain] = value

    return result


__all__ = ["WebsiteIntelligenceResult", "collect_website_intelligence"]
