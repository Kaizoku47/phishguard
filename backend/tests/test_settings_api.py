"""Settings page API: provider keys.

No provider is contacted: the key check is monkeypatched. These tests prove the
contract the page relies on: a key is never returned, a rejected key is never
written to disk, and saved keys survive in a 0600 file and apply to the running
process.
"""

from __future__ import annotations

import ipaddress
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from app.services import runtime_settings
from app.services.analysis import agent as agent_module
from app.services.analysis import intel
from app.services.mailbox import client as mailbox_client_module
from app.services.mailbox import poller as poller_module
from fastapi.testclient import TestClient

FORBIDDEN_KEY_TEXT = "synthetic-provider-key-value"


def _settings(tmp_path: Path) -> Settings:
    base = get_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "evidence_root": tmp_path / "evidence",
            "runtime_settings_path": tmp_path / "cfg" / "settings.json",
            "mailbox_enabled": False,
            "mailbox_credentials_path": tmp_path / "cfg" / "mailbox.json",
            "otx_api_key": None,
            "vt_api_key": None,
            "otx_enabled": True,
            "vt_enabled": True,
            "rdap_enabled": True,
            "dns_checks_enabled": True,
            "geo_enabled": True,
            "ai_scoring_enabled": True,
            "agent_enabled": True,
            "agent_provider": "nvidia_nim",
            "agent_base_url": "https://integrate.api.nvidia.com/v1",
            "agent_model": "nvidia/nemotron-3-ultra-550b-a55b",
            "agent_api_key": None,
            "agent_api_mode": "auto",
            "agent_display_name": "",
            "agent_context_tokens": None,
            "agent_needs_api_key": True,
        }
    )


@pytest.fixture
def settings_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # The background poller must never touch a real mailbox during the test.
    import contextlib

    @contextlib.contextmanager
    def _offline(_settings: Any):
        raise mailbox_client_module.MailboxError("connect_failed")
        yield  # pragma: no cover

    monkeypatch.setattr(poller_module.client, "session", _offline)
    with TestClient(create_app(_settings(tmp_path))) as active:
        yield active


def test_settings_start_with_no_keys_and_no_switches(settings_client: TestClient) -> None:
    response = settings_client.get("/api/v1/settings")

    assert response.status_code == 200
    body = response.json()
    assert "switches" not in body
    assert body["keys"] == {
        "otx": {"configured": False, "masked": None},
        "vt": {"configured": False, "masked": None},
    }
    providers = body["ai_providers"]
    assert len(providers) == 1
    ai = providers[0]
    assert ai["id"] == "default"
    assert ai["name"] == "NVIDIA NIM"
    assert ai["base_url"] == "https://integrate.api.nvidia.com/v1"
    assert ai["api_mode"] == "auto"
    assert ai["resolved_api_mode"] == "openai"
    assert ai["key"] == {"configured": False, "masked": None}
    assert ai["configured"] is False
    assert ai["saved"] is False


def test_switch_endpoint_is_gone(settings_client: TestClient) -> None:
    response = settings_client.put("/api/v1/settings/switches", json={"geo_enabled": False})

    assert response.status_code in {404, 405}


def test_connect_key_checks_then_stores_without_returning_it(
    settings_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked: list[str] = []

    def _accept(key: Any, settings: Any) -> None:
        checked.append(key.get_secret_value())

    monkeypatch.setattr(intel, "verify_otx_key", _accept)

    response = settings_client.post(
        "/api/v1/settings/keys/otx", json={"api_key": f" {FORBIDDEN_KEY_TEXT} "}
    )

    assert response.status_code == 200
    assert checked == [FORBIDDEN_KEY_TEXT]
    assert FORBIDDEN_KEY_TEXT not in response.text
    assert response.json()["keys"]["otx"] == {
        "configured": True,
        "masked": "synt********************alue",
    }
    assert response.json()["keys"]["vt"] == {"configured": False, "masked": None}

    target = tmp_path / "cfg" / "settings.json"
    assert FORBIDDEN_KEY_TEXT in target.read_text(encoding="utf-8")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert settings_client.app.state.settings.otx_api_key.get_secret_value() == FORBIDDEN_KEY_TEXT


def test_rejected_key_is_not_stored(
    settings_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _reject(key: Any, settings: Any) -> None:
        raise intel.IntelligenceUnavailableError("unauthorized")

    monkeypatch.setattr(intel, "verify_vt_key", _reject)

    response = settings_client.post("/api/v1/settings/keys/vt", json={"api_key": "wrong-key-value"})

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "The provider rejected that key. Check the key and try again."
    )
    assert not (tmp_path / "cfg" / "settings.json").exists()
    assert settings_client.get("/api/v1/settings").json()["keys"]["vt"] == {
        "configured": False,
        "masked": None,
    }


def test_unreachable_provider_is_reported_plainly(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _timeout(key: Any, settings: Any) -> None:
        raise intel.IntelligenceUnavailableError("provider_timeout")

    monkeypatch.setattr(intel, "verify_otx_key", _timeout)

    response = settings_client.post("/api/v1/settings/keys/otx", json={"api_key": "some-key"})

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "The provider could not be reached to check the key. Try again shortly."
    )


def test_malformed_key_is_refused_before_any_request(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = False

    def _never(key: Any, settings: Any) -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(intel, "verify_otx_key", _never)

    response = settings_client.post(
        "/api/v1/settings/keys/otx", json={"api_key": "a key with spaces"}
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "That key looks incomplete. Paste the full key and try again."
    )
    assert called is False


def test_remove_key_disconnects_it(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(intel, "verify_otx_key", lambda key, settings: None)
    settings_client.post("/api/v1/settings/keys/otx", json={"api_key": "some-key"})

    response = settings_client.delete("/api/v1/settings/keys/otx")

    assert response.status_code == 200
    assert response.json()["keys"]["otx"] == {"configured": False, "masked": None}
    assert settings_client.app.state.settings.otx_api_key is None
    assert settings_client.get("/api/v1/settings").json()["keys"]["otx"] == {
        "configured": False,
        "masked": None,
    }


def test_key_must_be_removed_before_it_can_change(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked = 0

    def _accept(key: Any, settings: Any) -> None:
        nonlocal checked
        checked += 1

    monkeypatch.setattr(intel, "verify_otx_key", _accept)
    settings_client.post("/api/v1/settings/keys/otx", json={"api_key": "first-key-value"})

    response = settings_client.post(
        "/api/v1/settings/keys/otx", json={"api_key": "second-key-value"}
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Remove the existing key before you connect a new one."
    assert checked == 1

    settings_client.delete("/api/v1/settings/keys/otx")
    response = settings_client.post(
        "/api/v1/settings/keys/otx", json={"api_key": "second-key-value"}
    )

    assert response.status_code == 200
    assert checked == 2


def test_short_key_is_fully_masked() -> None:
    assert runtime_settings.mask_key("short") == "*****"
    # The mask reveals only the first and last 4 characters.
    assert runtime_settings.mask_key("1234567890abcdef") == "1234********cdef"
    assert runtime_settings.mask_key(None) is None


def test_stored_settings_survive_a_restart(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "settings.json"
    runtime_settings.save(
        runtime_settings.RuntimeSettings(keys={"otx_api_key": "stored-key"}),
        target,
    )

    loaded = runtime_settings.load(target)
    applied = runtime_settings.apply_runtime(_settings(tmp_path), loaded)

    assert applied.otx_api_key is not None
    assert applied.otx_api_key.get_secret_value() == "stored-key"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_ai_probe_lists_models_and_never_returns_the_key(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, str, str | None]] = []

    def _models(settings: Any) -> list[dict[str, Any]]:
        key = settings.agent_api_key.get_secret_value() if settings.agent_api_key else None
        seen.append((settings.agent_base_url, settings.agent_api_mode, key))
        return [{"id": "asai/gpt-6-sol", "context_tokens": 200000}]

    monkeypatch.setattr(agent_module, "list_models", _models)

    response = settings_client.post(
        "/api/v1/settings/ai/probe",
        json={
            "base_url": " https://serveras.click/v1 ",
            "api_mode": "auto",
            "api_key": FORBIDDEN_KEY_TEXT,
        },
    )

    assert response.status_code == 200
    assert FORBIDDEN_KEY_TEXT not in response.text
    assert response.json() == {
        "api_mode": "openai",
        "models": [{"id": "asai/gpt-6-sol", "context_tokens": 200000}],
    }
    assert seen == [("https://serveras.click/v1", "auto", FORBIDDEN_KEY_TEXT)]


def test_ai_probe_rejects_an_invalid_base_url(settings_client: TestClient) -> None:
    response = settings_client.post(
        "/api/v1/settings/ai/probe",
        json={"base_url": "http://example.com/v1", "api_mode": "openai", "api_key": "k"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "That base URL is not valid. Use an HTTPS URL."


def test_ai_probe_reports_a_rejected_key_plainly(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _reject(settings: Any) -> list[dict[str, Any]]:
        raise agent_module.AgentProviderError("unavailable", "unauthorized")

    monkeypatch.setattr(agent_module, "list_models", _reject)

    response = settings_client.post(
        "/api/v1/settings/ai/probe",
        json={"base_url": "https://serveras.click/v1", "api_mode": "openai", "api_key": "bad"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "The provider rejected that key. Check the key and try again."
    )


def test_save_ai_provider_checks_then_stores_without_returning_the_key(
    settings_client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        agent_module,
        "list_models",
        lambda settings: [
            {"id": "asai/gpt-6-sol", "context_tokens": 200000},
            {"id": "asai/claude-sonnet-5", "context_tokens": 1000000},
        ],
    )
    probed: list[tuple[str, str, Any]] = []

    def _probe(settings: Any) -> None:
        probed.append(
            (settings.agent_model, settings.agent_base_url, settings.agent_context_tokens)
        )

    monkeypatch.setattr(agent_module, "probe_provider", _probe)

    response = settings_client.put(
        "/api/v1/settings/ai",
        json={
            "name": "asAi",
            "base_url": "https://serveras.click/v1",
            "api_mode": "openai",
            "model": "asai/gpt-6-sol",
            "context_tokens": None,
            "needs_api_key": True,
            "api_key": FORBIDDEN_KEY_TEXT,
        },
    )

    assert response.status_code == 200
    assert FORBIDDEN_KEY_TEXT not in response.text
    ai = response.json()["ai_providers"][0]
    assert ai["id"]
    assert ai["name"] == "asAi"
    assert ai["base_url"] == "https://serveras.click/v1"
    assert ai["api_mode"] == "openai"
    assert ai["model"] == "asai/gpt-6-sol"
    assert ai["context_tokens"] == 200000
    assert ai["needs_api_key"] is True
    assert ai["key"]["configured"] is True
    assert ai["configured"] is True
    assert ai["saved"] is True
    assert probed == [("asai/gpt-6-sol", "https://serveras.click/v1", 200000)]

    live = settings_client.app.state.settings
    assert live.agent_base_url == "https://serveras.click/v1"
    assert live.agent_model == "asai/gpt-6-sol"
    assert live.agent_api_mode == "openai"
    assert live.agent_context_tokens == 200000
    assert live.agent_provider == "custom"
    assert live.agent_api_key.get_secret_value() == FORBIDDEN_KEY_TEXT
    assert len(live.agent_providers) == 1
    assert live.agent_providers[0].id == ai["id"]
    assert live.agent_providers[0].model == "asai/gpt-6-sol"

    target = tmp_path / "cfg" / "settings.json"
    assert FORBIDDEN_KEY_TEXT in target.read_text(encoding="utf-8")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_save_ai_provider_rejects_an_unavailable_model(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        agent_module,
        "list_models",
        lambda settings: [{"id": "only/this-model", "context_tokens": None}],
    )

    response = settings_client.put(
        "/api/v1/settings/ai",
        json={
            "name": "asAi",
            "base_url": "https://serveras.click/v1",
            "api_mode": "openai",
            "model": "missing/model",
            "needs_api_key": True,
            "api_key": FORBIDDEN_KEY_TEXT,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "That model is not available at this endpoint. Pick another model."
    )


def test_keyless_ai_provider_saves_without_a_key(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        agent_module,
        "list_models",
        lambda settings: [{"id": "llama3", "context_tokens": 8192}],
    )
    monkeypatch.setattr(agent_module, "probe_provider", lambda settings: None)

    response = settings_client.put(
        "/api/v1/settings/ai",
        json={
            "name": "Local Ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "api_mode": "openai",
            "model": "llama3",
            "needs_api_key": False,
        },
    )

    assert response.status_code == 200
    ai = response.json()["ai_providers"][0]
    assert ai["key"] == {"configured": False, "masked": None}
    assert ai["needs_api_key"] is False
    assert ai["configured"] is True
    assert ai["context_tokens"] == 8192
    assert settings_client.app.state.settings.agent_api_key is None


def test_ai_provider_stored_settings_survive_a_restart(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "settings.json"
    runtime_settings.save(
        runtime_settings.RuntimeSettings(
            keys={},
            ai_providers=(
                {
                    "id": "prov1",
                    "name": "asAi",
                    "base_url": "https://serveras.click/v1",
                    "api_mode": "openai",
                    "context_tokens": 200000,
                    "model": "asai/gpt-6-sol",
                    "needs_api_key": True,
                    "api_key": "stored-ai-key",
                },
            ),
        ),
        target,
    )

    loaded = runtime_settings.load(target)
    applied = runtime_settings.apply_runtime(_settings(tmp_path), loaded)

    assert applied.agent_base_url == "https://serveras.click/v1"
    assert applied.agent_model == "asai/gpt-6-sol"
    assert applied.agent_api_mode == "openai"
    assert applied.agent_context_tokens == 200000
    assert applied.agent_display_name == "asAi"
    assert applied.agent_provider == "custom"
    assert applied.agent_api_key.get_secret_value() == "stored-ai-key"
    assert len(applied.agent_providers) == 1
    assert applied.agent_providers[0].id == "prov1"
    assert applied.agent_providers[0].api_key.get_secret_value() == "stored-ai-key"


def test_malformed_settings_file_raises_instead_of_half_applying(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{not json", encoding="utf-8")

    with pytest.raises(runtime_settings.RuntimeSettingsError):
        runtime_settings.load(target)


def _save_provider(
    client: TestClient,
    *,
    name: str,
    base_url: str,
    model: str,
    api_key: str | None = None,
    provider_id: str | None = None,
    needs_api_key: bool = True,
) -> Any:
    payload: dict[str, Any] = {
        "name": name,
        "base_url": base_url,
        "api_mode": "openai",
        "model": model,
        "needs_api_key": needs_api_key,
    }
    if provider_id is not None:
        payload["id"] = provider_id
    if api_key is not None:
        payload["api_key"] = api_key
    return client.put("/api/v1/settings/ai", json=payload)


def test_multiple_ai_providers_can_be_ordered_switched_and_removed(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        agent_module,
        "list_models",
        lambda settings: [
            {"id": "m1", "context_tokens": 1000},
            {"id": "m2", "context_tokens": 2000},
        ],
    )
    monkeypatch.setattr(agent_module, "probe_provider", lambda settings: None)

    first = _save_provider(
        settings_client,
        name="First",
        base_url="https://one.example/v1",
        model="m1",
        api_key="key-one",
    )
    assert first.status_code == 200
    second = _save_provider(
        settings_client,
        name="Second",
        base_url="https://two.example/v1",
        model="m2",
        api_key="key-two",
    )
    assert second.status_code == 200
    providers = second.json()["ai_providers"]
    assert [item["name"] for item in providers] == ["First", "Second"]
    assert settings_client.app.state.settings.agent_base_url == "https://one.example/v1"
    assert settings_client.app.state.settings.agent_model == "m1"

    reordered = settings_client.put(
        "/api/v1/settings/ai/order", json={"ids": [providers[1]["id"], providers[0]["id"]]}
    )
    assert reordered.status_code == 200
    assert [item["name"] for item in reordered.json()["ai_providers"]] == ["Second", "First"]
    live = settings_client.app.state.settings
    assert live.agent_base_url == "https://two.example/v1"
    assert live.agent_model == "m2"
    assert [item.name for item in live.agent_providers] == ["Second", "First"]

    bad_order = settings_client.put("/api/v1/settings/ai/order", json={"ids": ["missing"]})
    assert bad_order.status_code == 400
    assert bad_order.json()["detail"] == (
        "The provider order is not valid. Reload the page and try again."
    )

    removed = settings_client.delete(f"/api/v1/settings/ai/{providers[1]['id']}")
    assert removed.status_code == 200
    assert [item["name"] for item in removed.json()["ai_providers"]] == ["First"]
    assert settings_client.app.state.settings.agent_base_url == "https://one.example/v1"

    missing = settings_client.delete("/api/v1/settings/ai/missing")
    assert missing.status_code == 404
    assert missing.json()["detail"] == (
        "That AI provider is not saved. Reload the page and try again."
    )


def test_editing_a_provider_keeps_its_position_and_saved_key(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, str | None]] = []

    def _models(settings: Any) -> list[dict[str, Any]]:
        key = settings.agent_api_key.get_secret_value() if settings.agent_api_key else None
        seen.append((settings.agent_base_url, key))
        return [
            {"id": "m1", "context_tokens": 1000},
            {"id": "m2", "context_tokens": 2000},
            {"id": "m3", "context_tokens": 3000},
        ]

    monkeypatch.setattr(agent_module, "list_models", _models)
    monkeypatch.setattr(agent_module, "probe_provider", lambda settings: None)
    _save_provider(
        settings_client,
        name="First",
        base_url="https://one.example/v1",
        model="m1",
        api_key="key-one",
    )
    saved = _save_provider(
        settings_client,
        name="Second",
        base_url="https://two.example/v1",
        model="m2",
        api_key="key-two",
    )
    providers = saved.json()["ai_providers"]
    second_id = providers[1]["id"]
    seen.clear()

    edited = _save_provider(
        settings_client,
        provider_id=second_id,
        name="Second edited",
        base_url="https://two.example/v1",
        model="m3",
    )

    assert edited.status_code == 200
    result = edited.json()["ai_providers"]
    assert [item["id"] for item in result] == [providers[0]["id"], second_id]
    assert result[1]["name"] == "Second edited"
    assert result[1]["model"] == "m3"
    assert result[1]["key"]["configured"] is True
    assert seen == [("https://two.example/v1", "key-two")]


def test_probe_can_use_a_saved_provider_key(
    settings_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        agent_module,
        "list_models",
        lambda settings: [{"id": "m1", "context_tokens": 1000}],
    )
    monkeypatch.setattr(agent_module, "probe_provider", lambda settings: None)
    saved = _save_provider(
        settings_client,
        name="First",
        base_url="https://one.example/v1",
        model="m1",
        api_key="key-one",
    )
    provider_id = saved.json()["ai_providers"][0]["id"]
    seen: list[tuple[str, str | None]] = []

    def _capture(settings: Any) -> list[dict[str, Any]]:
        key = settings.agent_api_key.get_secret_value() if settings.agent_api_key else None
        seen.append((settings.agent_base_url, key))
        return [{"id": "m1", "context_tokens": 1000}]

    monkeypatch.setattr(agent_module, "list_models", _capture)
    response = settings_client.post(
        "/api/v1/settings/ai/probe",
        json={
            "base_url": "https://one.example/v1",
            "api_mode": "openai",
            "provider_id": provider_id,
        },
    )

    assert response.status_code == 200
    assert seen == [("https://one.example/v1", "key-one")]


def test_legacy_single_ai_settings_load_as_one_provider(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(
            {
                "keys": {},
                "ai": {
                    "name": "asAi",
                    "base_url": "https://serveras.click/v1",
                    "api_mode": "openai",
                    "context_tokens": 200000,
                    "model": "asai/gpt-6-sol",
                    "needs_api_key": True,
                    "api_key": "stored-ai-key",
                },
            }
        ),
        encoding="utf-8",
    )

    loaded = runtime_settings.load(target)
    applied = runtime_settings.apply_runtime(_settings(tmp_path), loaded)

    assert len(loaded.ai_providers) == 1
    assert loaded.ai_providers[0]["id"]
    assert applied.agent_providers[0].name == "asAi"
    assert applied.agent_providers[0].model == "asai/gpt-6-sol"


def _raw_response(status: int, reason: str = "X") -> bytes:
    return f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n".encode("ascii")


def _patch_provider(monkeypatch: pytest.MonkeyPatch, response: bytes) -> None:
    monkeypatch.setattr(
        intel,
        "_validate_dns",
        lambda host, settings: (2, ipaddress.ip_address("93.184.216.34")),
    )
    monkeypatch.setattr(intel, "_pinned_https_get", lambda *args, **kwargs: response)


def test_verify_otx_key_accepts_200_and_rejects_401(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = _settings(tmp_path)
    from pydantic import SecretStr

    _patch_provider(monkeypatch, _raw_response(200, "OK"))
    intel.verify_otx_key(SecretStr("good-key"), settings)

    _patch_provider(monkeypatch, _raw_response(401, "Unauthorized"))
    with pytest.raises(intel.IntelligenceUnavailableError) as exc:
        intel.verify_otx_key(SecretStr("bad-key"), settings)
    assert exc.value.reason == "unauthorized"


def test_verify_vt_key_treats_404_as_an_authenticated_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = _settings(tmp_path)
    from pydantic import SecretStr

    _patch_provider(monkeypatch, _raw_response(404, "Not Found"))
    intel.verify_vt_key(SecretStr("good-key"), settings)

    _patch_provider(monkeypatch, _raw_response(403, "Forbidden"))
    with pytest.raises(intel.IntelligenceUnavailableError) as exc:
        intel.verify_vt_key(SecretStr("bad-key"), settings)
    assert exc.value.reason == "unauthorized"
