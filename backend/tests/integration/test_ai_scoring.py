"""Integration tests for the AI scoring engine and combined risk result.

The provider is faked: these tests pin storage, the report contract and the
compulsory-engine boundary, not model quality. AI is on by default; when it is
enabled, a provider failure or an invalid answer fails the investigation and
stores no partial result.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from app.services.analysis import ai_engine
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine


def _latest_evidence(settings: Settings) -> UUID:
    from app.models import EmailEvidence

    async def _read() -> UUID:
        engine = create_async_engine(settings.database_url_test, pool_pre_ping=True)
        try:
            async with engine.connect() as connection:
                value = await connection.scalar(
                    select(EmailEvidence.id).order_by(EmailEvidence.received_at.desc()).limit(1)
                )
            assert value is not None
            return UUID(str(value))
        finally:
            await engine.dispose()

    return asyncio.run(_read())


pytestmark = pytest.mark.integration

TEST_KEY = "test-provider-key-for-ai-scoring"

MESSAGE = (
    b"From: Microsoft Account Team <security@ms-account-verify.com>\r\n"
    b"To: analyst@example.com\r\n"
    b"Reply-To: Helpdesk <helpdesk@example.net>\r\n"
    b"Subject: Your account is suspended today\r\n"
    b"Date: Thu, 17 Dec 2026 10:00:00 +0000\r\n"
    b"Message-ID: <ai-score-1@example.com>\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
    b"Your Microsoft 365 account will be suspended today. Confirm your password "
    b"at https://ms-account-verify.com/login?verify=1 or lose access. "
    b"Do not tell your manager.\r\n"
)


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base = get_settings()
    values: dict[str, object] = {
        "evidence_root": tmp_path / "evidence",
        "database_url": base.database_url_test,
        "postgres_db": base.postgres_test_db,
        "agent_enabled": False,
        "agent_api_key": None,
        "otx_api_key": None,
        "otx_enabled": False,
        "rdap_enabled": False,
        "dns_checks_enabled": False,
        "geo_enabled": False,
        "vt_enabled": False,
    }
    values.update(overrides)
    return base.model_copy(update=values)


async def _reset(url: str) -> None:
    from app.db.target import validate_test_target

    validate_test_target(url)
    engine = create_async_engine(url, pool_pre_ping=True)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "TRUNCATE email_attachments, parsed_emails, analysis_results, "
                    "audit_events, mailbox_cursor, email_evidence CASCADE"
                )
            )
    finally:
        await engine.dispose()


def _client(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def noop(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", noop)
    # The guard's AI probe is separate from the scoring call under test.
    monkeypatch.setattr("app.services.analysis.preflight.probe_ai", lambda settings: None)
    return TestClient(create_app(settings))


def _upload(client: TestClient) -> UUID:
    response = client.post(
        "/api/v1/emails",
        headers={"content-type": "message/rfc822"},
        content=MESSAGE,
    )
    assert response.status_code == 201
    return UUID(response.json()["id"])


def _payload(content: str, finish_reason: str = "stop") -> dict[str, Any]:
    return {
        "choices": [
            {
                "finish_reason": finish_reason,
                "message": {"role": "assistant", "content": content},
            }
        ]
    }


def _fake_provider(ids: list[str]) -> Any:
    content = json.dumps(
        {
            "findings": [
                {"id": finding_id, "reason": "The message text supports this."}
                for finding_id in ids
            ]
        }
    )

    def fake(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return _payload(content)

    return fake


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: Settings, fake: Any
) -> tuple[Settings, Any]:
    asyncio.run(_reset(settings.database_url_test))
    if fake is not None:
        monkeypatch.setattr(ai_engine, "_post_chat_completion", fake)
    client = _client(settings, monkeypatch)
    with client:
        evidence_id = _upload(client)
        report = client.get(f"/api/v1/emails/{evidence_id}/report")
        assert report.status_code == 200
        return settings, report.json()


def test_ai_findings_and_combined_score_are_stored_and_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(
        tmp_path,
        ai_scoring_enabled=True,
        agent_api_key=SecretStr(TEST_KEY),
    )
    fake = _fake_provider(["ai_urgency_manipulation", "ai_credential_harvesting"])
    _, report = _run(tmp_path, monkeypatch, settings, fake)

    assert report["ai_status"] == "available"
    assert report["ai_reason"] is None
    assert report["coverage"] == "both"
    assert report["ai_score"] is not None and report["ai_score"] > 0
    assert report["combined_score"] >= report["score"]
    assert report["combined_score"] <= min(100, report["score"] + 25)
    assert report["ai_policy_version"] == "2.1.0"
    assert report["ai_engine_version"] == "1.0.0"
    ids = [item["id"] for item in report["ai_findings"]]
    assert ids == ["ai_credential_harvesting", "ai_urgency_manipulation"]
    assert all(item["reason"] for item in report["ai_findings"])
    # The deterministic band follows the deterministic score only.
    score = report["score"]
    expected = (
        "low" if score < 25 else "medium" if score < 50 else "high" if score < 80 else "critical"
    )
    assert report["risk_band"] == expected


def test_deterministic_score_is_unchanged_by_the_ai_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _settings(tmp_path, ai_scoring_enabled=False)
    _, plain = _run(tmp_path, monkeypatch, base, None)
    enabled = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=SecretStr(TEST_KEY))
    fake = _fake_provider(["ai_urgency_manipulation", "ai_pretexting"])
    _, with_ai = _run(tmp_path, monkeypatch, enabled, fake)

    assert with_ai["score"] == plain["score"]
    assert with_ai["risk_band"] == plain["risk_band"]
    assert with_ai["engine_version"] == plain["engine_version"]
    assert plain["ai_status"] == "disabled"
    assert plain["coverage"] == "deterministic_only"
    assert plain["combined_score"] == plain["score"]
    assert plain["ai_findings"] == []
    assert with_ai["combined_score"] == min(100, with_ai["score"] + with_ai["ai_score"])


def _assert_investigation_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: Any) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=SecretStr(TEST_KEY))
    asyncio.run(_reset(settings.database_url_test))
    monkeypatch.setattr(ai_engine, "_post_chat_completion", fake)
    with _client(settings, monkeypatch) as client:
        evidence_id = _upload(client)
        # Upload stored the evidence, but its automatic investigation failed.
        assert client.get(f"/api/v1/emails/{evidence_id}/report").status_code == 409
        failed = client.post(f"/api/v1/emails/{evidence_id}/analyze")
        assert failed.status_code == 503
        assert failed.json() == {"detail": "Investigation failed."}
        # No partial result was stored, so a retry after recovery succeeds.
        monkeypatch.setattr(
            ai_engine,
            "_post_chat_completion",
            _fake_provider(["ai_urgency_manipulation"]),
        )
        retry = client.post(f"/api/v1/emails/{evidence_id}/analyze")
        assert retry.status_code == 202
        report = client.get(f"/api/v1/emails/{evidence_id}/report")
        assert report.status_code == 200
        assert report.json()["ai_status"] == "available"


def test_provider_failure_fails_the_investigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: Any, **kwargs: Any) -> Any:
        from app.services.analysis.agent import AgentProviderError

        raise AgentProviderError("unavailable", "provider timeout")

    _assert_investigation_fails(tmp_path, monkeypatch, fail)


def test_invalid_model_output_fails_the_investigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _assert_investigation_fails(tmp_path, monkeypatch, _fake_provider(["ai_not_in_table"]))


def test_missing_provider_key_blocks_the_investigation_before_it_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=None)
    asyncio.run(_reset(settings.database_url_test))
    with _client(settings, monkeypatch) as client:
        failed = client.post(
            "/api/v1/emails",
            headers={"content-type": "message/rfc822"},
            content=MESSAGE,
        )
        assert failed.status_code == 503
        assert failed.json() == {
            "detail": (
                "The investigation did not start. The AI service is not configured. "
                "Set up the AI provider in Settings and try again."
            )
        }
        # No analysis row was written, so the report stays unavailable.
        evidence_id = _latest_evidence(settings)
        assert client.get(f"/api/v1/emails/{evidence_id}/report").status_code == 409
        blocked = client.post(f"/api/v1/emails/{evidence_id}/analyze")
        assert blocked.status_code == 503
        assert blocked.json()["detail"].startswith("The investigation did not start.")


def test_deterministic_engine_failure_fails_the_investigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=False)
    asyncio.run(_reset(settings.database_url_test))

    def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("deterministic engine failed")

    from app.services.analysis import service as service_module

    monkeypatch.setattr(service_module, "build_score_result", explode)
    with _client(settings, monkeypatch) as client:
        evidence_id = _upload(client)
        assert client.get(f"/api/v1/emails/{evidence_id}/report").status_code == 409
        response = client.post(f"/api/v1/emails/{evidence_id}/analyze")
        assert response.status_code == 503


def test_ai_scoring_is_enabled_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(tmp_path, agent_api_key=SecretStr(TEST_KEY))
    assert settings.ai_scoring_enabled is True
    _, report = _run(tmp_path, monkeypatch, settings, _fake_provider(["ai_urgency_manipulation"]))
    assert report["ai_status"] == "available"
    assert report["coverage"] == "both"


def test_analyst_verdict_does_not_change_the_ai_or_combined_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path, ai_scoring_enabled=True, agent_api_key=SecretStr(TEST_KEY))
    asyncio.run(_reset(settings.database_url_test))
    monkeypatch.setattr(
        ai_engine,
        "_post_chat_completion",
        _fake_provider(["ai_urgency_manipulation", "ai_credential_harvesting"]),
    )
    with _client(settings, monkeypatch) as client:
        evidence_id = _upload(client)
        before = client.get(f"/api/v1/emails/{evidence_id}/report").json()
        verdict = client.put(f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": "malicious"})
        assert verdict.status_code == 200
        after = client.get(f"/api/v1/emails/{evidence_id}/report").json()

    assert after["analyst_verdict"] == "malicious"
    assert after["score"] == before["score"]
    assert after["risk_band"] == before["risk_band"]
    assert after["ai_score"] == before["ai_score"]
    assert after["ai_findings"] == before["ai_findings"]
    assert after["combined_score"] == before["combined_score"]
    assert after["combined_band"] == before["combined_band"]
