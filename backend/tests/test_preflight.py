"""Pre-start guard tests: every enabled check must pass before the start."""

from __future__ import annotations

from pathlib import Path

import pytest
from app.core.config import Settings, get_settings
from app.core.exceptions import InvestigationBlockedError
from app.services.analysis import preflight
from app.services.analysis.agent import AgentProviderError
from app.services.analysis.intel import IntelligenceUnavailableError


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base = get_settings()
    values: dict[str, object] = {
        "environment": "test",
        "evidence_root": tmp_path / "evidence",
        "agent_enabled": False,
        "ai_scoring_enabled": False,
        "agent_api_key": None,
        "otx_enabled": False,
        "vt_enabled": False,
        "rdap_enabled": False,
        "dns_checks_enabled": False,
        "geo_enabled": False,
        "vt_url_enabled": False,
    }
    values.update(overrides)
    return base.model_copy(update=values)


def test_all_disabled_passes_without_a_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: object, **kwargs: object) -> None:
        raise AssertionError("a disabled check must not be probed")

    for name in ("probe_ai", "probe_otx", "probe_vt", "probe_rdap", "probe_dns", "probe_geo"):
        monkeypatch.setattr(preflight, name, explode)

    preflight.check_preflight(_settings(tmp_path))


def test_ai_rate_limit_blocks_with_plain_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key="synthetic-key")

    def limited(settings: Settings) -> None:
        raise AgentProviderError("unavailable", "quota exceeded")

    monkeypatch.setattr(preflight, "probe_ai", limited)

    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(settings)
    assert (exc.value.provider, exc.value.reason) == ("ai", "rate_limited")
    assert preflight.blocked_detail("ai", "rate_limited") == (
        "The investigation did not start. The AI service is rate limited. Try again later."
    )


def test_ai_provider_error_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(tmp_path, agent_enabled=True, agent_api_key="synthetic-key")

    def fail(settings: Settings) -> None:
        raise AgentProviderError("unavailable", "provider error")

    monkeypatch.setattr(preflight, "probe_ai", fail)

    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(settings)
    assert (exc.value.provider, exc.value.reason) == ("ai", "unavailable")


def test_missing_ai_key_blocks(tmp_path: Path) -> None:
    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(_settings(tmp_path, ai_scoring_enabled=True))
    assert (exc.value.provider, exc.value.reason) == ("ai", "missing_key")


def test_otx_rate_limit_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(tmp_path, otx_enabled=True, otx_api_key="synthetic-key")

    def limited(settings: Settings) -> None:
        raise IntelligenceUnavailableError("provider_rate_limited")

    monkeypatch.setattr(preflight, "probe_otx", limited)

    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(settings)
    assert (exc.value.provider, exc.value.reason) == ("otx", "rate_limited")
    assert preflight.blocked_detail("otx", "rate_limited") == (
        "The investigation did not start. OTX is rate limited. Try again later."
    )


def test_missing_otx_key_blocks_with_settings_hint(tmp_path: Path) -> None:
    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(_settings(tmp_path, otx_enabled=True, otx_api_key=None))
    assert (exc.value.provider, exc.value.reason) == ("otx", "missing_key")
    assert preflight.blocked_detail("otx", "missing_key") == (
        "The investigation did not start. OTX is not configured. "
        "Connect a key in Settings and try again."
    )


def test_vt_missing_key_blocks(tmp_path: Path) -> None:
    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(_settings(tmp_path, vt_enabled=True, vt_api_key=None))
    assert (exc.value.provider, exc.value.reason) == ("vt", "missing_key")


def test_vt_url_missing_key_blocks(tmp_path: Path) -> None:
    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(_settings(tmp_path, vt_url_enabled=True, vt_api_key=None))
    assert (exc.value.provider, exc.value.reason) == ("vt", "missing_key")


def test_vt_url_probe_runs_when_switch_is_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[str] = []
    monkeypatch.setattr(preflight, "probe_vt", lambda settings: called.append("vt"))
    preflight.check_preflight(_settings(tmp_path, vt_url_enabled=True, vt_api_key="synthetic-key"))
    assert called == ["vt"]


def test_enabled_probes_all_run_before_passing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[str] = []
    for name in ("probe_ai", "probe_otx", "probe_vt", "probe_rdap", "probe_dns", "probe_geo"):
        monkeypatch.setattr(preflight, name, lambda settings, key=name: called.append(key))

    settings = _settings(
        tmp_path,
        ai_scoring_enabled=True,
        agent_api_key="synthetic-key",
        otx_enabled=True,
        otx_api_key="synthetic-key",
        vt_enabled=True,
        vt_api_key="synthetic-key",
        rdap_enabled=True,
        dns_checks_enabled=True,
        geo_enabled=True,
    )

    preflight.check_preflight(settings)
    assert set(called) == {
        "probe_ai",
        "probe_otx",
        "probe_vt",
        "probe_rdap",
        "probe_dns",
        "probe_geo",
    }


def test_keyless_service_failure_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(tmp_path, dns_checks_enabled=True)

    def timeout(settings: Settings) -> None:
        raise IntelligenceUnavailableError("provider_timeout")

    monkeypatch.setattr(preflight, "probe_dns", timeout)

    with pytest.raises(InvestigationBlockedError) as exc:
        preflight.check_preflight(settings)
    assert (exc.value.provider, exc.value.reason) == ("dns", "unavailable")
