"""Stage progress for the investigation report card."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from app.services.analysis import progress as progress_module
from app.services.analysis import service as service_module


def test_stage_lifecycle_keeps_only_known_stages() -> None:
    key = uuid4()
    assert progress_module.get_investigation_stage(key) is None

    progress_module.set_investigation_stage(key, progress_module.STAGE_SIGNALS)
    assert progress_module.get_investigation_stage(key) == progress_module.STAGE_SIGNALS

    progress_module.set_investigation_stage(key, "not-a-stage")
    assert progress_module.get_investigation_stage(key) == progress_module.STAGE_SIGNALS

    progress_module.clear_investigation_stage(key)
    assert progress_module.get_investigation_stage(key) is None


def test_run_investigation_sets_and_clears_the_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = uuid4()
    seen: list[str] = []

    def fake_preflight(settings: object) -> None:
        return None

    async def fake_analyse(evidence_id, session_factory, settings, progress=None):
        seen.append(progress_module_stage(key))
        assert progress is not None
        progress(progress_module.STAGE_SIGNALS)
        seen.append(progress_module_stage(key))
        return object()

    monkeypatch.setattr(service_module, "check_preflight", fake_preflight)
    monkeypatch.setattr(service_module, "analyse_and_persist", fake_analyse)

    settings = SimpleNamespace(agent_enabled=False)
    asyncio.run(service_module.run_investigation(UUID(int=1), object(), settings, progress_key=key))

    assert seen == [progress_module.STAGE_PREFLIGHT, progress_module.STAGE_SIGNALS]
    assert progress_module.get_investigation_stage(key) is None


def progress_module_stage(key: UUID) -> str | None:
    return progress_module.get_investigation_stage(key)
