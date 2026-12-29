"""Process-local stage of an active investigation.

The UI shows which stage is running while the long investigation request is in
flight. Only the stage name is kept: no message content, provider response or
secret belongs here. Entries are cleared when the investigation ends, and the
dictionary is process-local because PHISHGUARD runs as one local process.
"""

from __future__ import annotations

from threading import Lock
from uuid import UUID

STAGE_PREFLIGHT = "preflight"
STAGE_SIGNALS = "signals"
STAGE_WEBSITE_PAGE = "website_page"
STAGE_INTELLIGENCE_REPUTATION = "intelligence_reputation"
STAGE_INTELLIGENCE_FILES = "intelligence_files"
STAGE_INTELLIGENCE_DNS = "intelligence_dns"
STAGE_INTELLIGENCE_GEO = "intelligence_geo"
STAGE_INTELLIGENCE_REGISTRATION = "intelligence_registration"
STAGE_SCORING = "scoring"
STAGE_AI_SCORING = "ai_scoring"
STAGE_NARRATIVE = "narrative"

STAGES = frozenset(
    {
        STAGE_PREFLIGHT,
        STAGE_SIGNALS,
        STAGE_WEBSITE_PAGE,
        STAGE_INTELLIGENCE_REPUTATION,
        STAGE_INTELLIGENCE_FILES,
        STAGE_INTELLIGENCE_DNS,
        STAGE_INTELLIGENCE_GEO,
        STAGE_INTELLIGENCE_REGISTRATION,
        STAGE_SCORING,
        STAGE_AI_SCORING,
        STAGE_NARRATIVE,
    }
)

_LOCK = Lock()
_ACTIVE: dict[UUID, str] = {}


def set_investigation_stage(key: UUID, stage: str) -> None:
    """Record the latest stage for one active investigation or upload."""
    if stage not in STAGES:
        return
    with _LOCK:
        _ACTIVE[key] = stage


def get_investigation_stage(key: UUID) -> str | None:
    """Return the active stage, or ``None`` when no investigation is running."""
    with _LOCK:
        return _ACTIVE.get(key)


def clear_investigation_stage(key: UUID) -> None:
    """Drop the entry after success, failure or cancellation."""
    with _LOCK:
        _ACTIVE.pop(key, None)


__all__ = [
    "STAGE_AI_SCORING",
    "STAGE_INTELLIGENCE_DNS",
    "STAGE_INTELLIGENCE_FILES",
    "STAGE_INTELLIGENCE_GEO",
    "STAGE_INTELLIGENCE_REGISTRATION",
    "STAGE_INTELLIGENCE_REPUTATION",
    "STAGE_NARRATIVE",
    "STAGE_PREFLIGHT",
    "STAGE_SCORING",
    "STAGE_SIGNALS",
    "STAGE_WEBSITE_PAGE",
    "STAGES",
    "clear_investigation_stage",
    "get_investigation_stage",
    "set_investigation_stage",
]
