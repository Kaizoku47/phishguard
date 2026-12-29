"""Pre-start guard for one investigation.

The guard runs before any analysis work starts. Every enabled external check
must be able to complete. If one cannot (missing key, rejected key, rate limit,
timeout or outage), the investigation does not start, so a report is never
stored with a known gap.

Each check is one small provider probe. The result is turned into a short,
plain sentence in :data:`BLOCKED_DETAILS`; technical detail is not sent to the
browser.
"""

from __future__ import annotations

from app.core.config import Settings, has_usable_ai_provider
from app.core.exceptions import InvestigationBlockedError
from app.services.analysis import agent, intel

#: Fixed probe targets. No message content is used by the guard.
PROBE_DOMAIN = "example.com"
PROBE_ADDRESS = "93.184.216.34"

_REASON_WORDS: dict[str, str] = {
    "missing_key": "is not configured",
    "unauthorized": "rejected its key",
    "rate_limited": "is rate limited",
    "unavailable": "could not be reached",
}

_PROVIDER_WORDS: dict[str, str] = {
    "ai": "The AI service",
    "otx": "OTX",
    "vt": "VirusTotal",
    "rdap": "RDAP",
    "dns": "the DNS resolver",
    "geo": "the location service",
}

_FIX_WORDS: dict[str, str] = {
    "ai": "Set up the AI provider in Settings and try again.",
    "otx": "Connect a key in Settings and try again.",
    "vt": "Connect a key in Settings and try again.",
}


def blocked_detail(provider: str, reason: str) -> str:
    """Build the curated sentence for one blocked investigation."""
    subject = _PROVIDER_WORDS.get(provider, "A required service")
    problem = _REASON_WORDS.get(reason, "could not be reached")
    if reason == "missing_key":
        fix = _FIX_WORDS.get(provider, "Try again later.")
    elif reason == "unauthorized":
        fix = "Check the key and try again."
    elif reason == "rate_limited":
        fix = "Try again later."
    else:
        fix = "Try again later."
    return f"The investigation did not start. {subject} {problem}. {fix}"


def _reason_for(exc: Exception) -> str:
    reason = getattr(exc, "reason", "")
    if reason == "provider_rate_limited":
        return "rate_limited"
    if reason == "unauthorized":
        return "unauthorized"
    return "unavailable"


def probe_ai(settings: Settings) -> None:
    """Check that the AI provider answers one tiny request."""
    agent.probe_provider(settings)


def probe_otx(settings: Settings) -> None:
    """Check that OTX accepts the key and is not rate limiting."""
    key = settings.otx_api_key
    if key is None:
        raise intel.IntelligenceUnavailableError("api_key_not_configured")
    intel.verify_otx_key(key, settings)


def probe_vt(settings: Settings) -> None:
    """Check that VirusTotal accepts the key and is not rate limiting."""
    key = settings.vt_api_key
    if key is None:
        raise intel.IntelligenceUnavailableError("api_key_not_configured")
    intel.verify_vt_key(key, settings)


def probe_rdap(settings: Settings) -> None:
    """Check that the RDAP bootstrap host answers."""
    intel._rdap_bootstrap_hosts(settings)


def probe_dns(settings: Settings) -> None:
    """Check that the DNS-over-HTTPS resolver answers."""
    intel.lookup_dns(PROBE_DOMAIN, settings)


def probe_geo(settings: Settings) -> None:
    """Check that the location service answers for one fixed public address."""
    intel.lookup_geo(PROBE_ADDRESS, settings)


def _require(provider: str, reason: str) -> None:
    raise InvestigationBlockedError(provider, reason)


def check_preflight(settings: Settings) -> None:
    """Raise ``InvestigationBlockedError`` when a needed check will fail.

    Only enabled checks are probed. Disabled checks (env flags) are skipped.
    """
    if settings.ai_scoring_enabled or settings.agent_enabled:
        if not has_usable_ai_provider(settings):
            _require("ai", "missing_key")
        try:
            probe_ai(settings)
        except agent.AgentProviderError as exc:
            _require("ai", "rate_limited" if exc.reason == "quota exceeded" else "unavailable")
        except Exception:
            _require("ai", "unavailable")

    if getattr(settings, "otx_enabled", True):
        try:
            probe_otx(settings)
        except intel.IntelligenceUnavailableError as exc:
            if exc.reason == "api_key_not_configured":
                _require("otx", "missing_key")
            _require("otx", _reason_for(exc))
        except Exception:
            _require("otx", "unavailable")

    if getattr(settings, "vt_enabled", False):
        try:
            probe_vt(settings)
        except intel.IntelligenceUnavailableError as exc:
            if exc.reason == "api_key_not_configured":
                _require("vt", "missing_key")
            _require("vt", _reason_for(exc))
        except Exception:
            _require("vt", "unavailable")

    if getattr(settings, "vt_url_enabled", True):
        try:
            probe_vt(settings)
        except intel.IntelligenceUnavailableError as exc:
            if exc.reason == "api_key_not_configured":
                _require("vt", "missing_key")
            _require("vt", _reason_for(exc))
        except Exception:
            _require("vt", "unavailable")

    if getattr(settings, "rdap_enabled", True):
        try:
            probe_rdap(settings)
        except intel.IntelligenceUnavailableError as exc:
            _require("rdap", _reason_for(exc))
        except Exception:
            _require("rdap", "unavailable")

    if getattr(settings, "dns_checks_enabled", True):
        try:
            probe_dns(settings)
        except intel.IntelligenceUnavailableError as exc:
            _require("dns", _reason_for(exc))
        except Exception:
            _require("dns", "unavailable")

    if getattr(settings, "geo_enabled", True):
        try:
            probe_geo(settings)
        except intel.IntelligenceUnavailableError as exc:
            _require("geo", _reason_for(exc))
        except Exception:
            _require("geo", "unavailable")


__all__ = ["blocked_detail", "check_preflight"]
