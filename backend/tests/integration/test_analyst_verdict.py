"""Human analyst verdict: displayed beside the score and kept out of it.

These tests pin the boundary the feature exists for:

1. the verdict is stored on ``email_evidence`` and returned by the report;
2. setting or clearing it never changes the score, the band, the signals or
   the engine version — the engine is deterministic whatever a person writes;
3. every set or clear writes one ``analyst_verdict_set`` audit event with the
   new value only;
4. an unknown value is refused and a deleted or unknown evidence id is 404.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import UUID

import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.integration

MESSAGE = (
    b"From: Alice <alice@example.com>\r\n"
    b"To: analyst@example.com\r\n"
    b"Subject: analyst verdict probe\r\n"
    b"Date: Wed, 03 Dec 2026 10:00:00 +0000\r\n"
    b"Message-ID: <verdict1@example.com>\r\n\r\n"
    b"Body text\r\n"
)


def _settings(tmp_path: Path) -> Settings:
    base = get_settings()
    return base.model_copy(
        update={
            "evidence_root": tmp_path / "evidence",
            "database_url": base.database_url_test,
            "postgres_db": base.postgres_test_db,
            "agent_enabled": False,
            "agent_api_key": None,
            "ai_scoring_enabled": False,
            "otx_api_key": None,
            "otx_enabled": False,
            "vt_enabled": False,
            "rdap_enabled": False,
            "dns_checks_enabled": False,
            "geo_enabled": False,
        }
    )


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


async def _analyst_events(url: str) -> list[tuple[str | None, dict | None]]:
    engine = create_async_engine(url, pool_pre_ping=True)
    try:
        async with engine.connect() as connection:
            rows = await connection.execute(
                text(
                    "SELECT actor, detail FROM audit_events "
                    "WHERE event_type = 'analyst_verdict_set' ORDER BY occurred_at, id"
                )
            )
            return [(row[0], row[1]) for row in rows]
    finally:
        await engine.dispose()


@pytest.fixture
def verdict_settings(tmp_path: Path, clean_tables: None) -> Settings:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    return settings


@pytest.fixture
def verdict_client(verdict_settings: Settings, monkeypatch: pytest.MonkeyPatch):
    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    with TestClient(create_app(verdict_settings)) as client:
        yield client


def _upload(client: TestClient) -> UUID:
    response = client.post(
        "/api/v1/emails",
        headers={"content-type": "message/rfc822"},
        content=MESSAGE,
    )
    assert response.status_code == 201
    return UUID(response.json()["id"])


@pytest.mark.integration
def test_setting_a_verdict_leaves_the_deterministic_result_unchanged(
    verdict_client: TestClient, verdict_settings: Settings
) -> None:
    evidence_id = _upload(verdict_client)
    before = verdict_client.get(f"/api/v1/emails/{evidence_id}/report").json()
    assert before["analyst_verdict"] is None
    assert before["analyst_verdict_at"] is None

    response = verdict_client.put(
        f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": "malicious"}
    )
    assert response.status_code == 200
    assert response.json()["analyst_verdict"] == "malicious"
    assert response.json()["analyst_verdict_at"] is not None

    after = verdict_client.get(f"/api/v1/emails/{evidence_id}/report").json()
    assert after["analyst_verdict"] == "malicious"
    assert after["analyst_verdict_at"] is not None
    for key in (
        "score",
        "risk_band",
        "signals",
        "missing_evidence",
        "intelligence",
        "narrative",
        "narrative_status",
        "engine_version",
        "created_at",
    ):
        assert after[key] == before[key], key

    # Changing and clearing the verdict still leaves the result alone.
    for value in ("safe", "needs_review", None):
        changed = verdict_client.put(
            f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": value}
        )
        assert changed.status_code == 200
        assert changed.json()["analyst_verdict"] == value
        again = verdict_client.get(f"/api/v1/emails/{evidence_id}/report").json()
        for key in ("score", "risk_band", "signals", "engine_version"):
            assert again[key] == before[key], (value, key)
    assert again["analyst_verdict"] is None
    assert again["analyst_verdict_at"] is None


@pytest.mark.integration
def test_every_set_and_clear_writes_an_audit_event(
    verdict_client: TestClient, verdict_settings: Settings
) -> None:
    evidence_id = _upload(verdict_client)
    verdict_client.put(f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": "safe"})
    verdict_client.put(f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": None})

    events = asyncio.run(_analyst_events(verdict_settings.database_url_test))
    assert [detail for _, detail in events] == [{"verdict": "safe"}, {"verdict": None}]
    assert all(actor == "operator" for actor, _ in events)


@pytest.mark.integration
def test_an_unknown_verdict_is_refused_and_changes_nothing(
    verdict_client: TestClient,
) -> None:
    evidence_id = _upload(verdict_client)
    verdict_client.put(f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": "safe"})

    response = verdict_client.put(
        f"/api/v1/emails/{evidence_id}/verdict", json={"verdict": "phishing"}
    )
    assert response.status_code == 422
    report = verdict_client.get(f"/api/v1/emails/{evidence_id}/report").json()
    assert report["analyst_verdict"] == "safe"


@pytest.mark.integration
def test_verdict_on_an_unknown_message_is_not_found(verdict_client: TestClient) -> None:
    missing = UUID("11111111-1111-4111-8111-111111111111")
    response = verdict_client.put(
        f"/api/v1/emails/{missing}/verdict", json={"verdict": "malicious"}
    )
    assert response.status_code == 404
