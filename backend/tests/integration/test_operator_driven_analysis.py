"""Operator-driven investigation: collection and detection are separate.

A message pulled from the mailbox is stored and parsed, but nothing scores it
until ``POST /api/v1/emails/{id}/analyze`` is called. These tests pin the three
consequences that matter:

1. a collected message has no analysis row and therefore no score in the list;
2. the list still reports the trusted-authentication verdict, which no longer
   comes from the analysis row;
3. the analyze endpoint produces exactly one result and is safe to repeat.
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

#: The receiving provider wrote this header. It is only trustworthy because the
#: row's source is ``mailbox`` and the authserv-id is configured.
MESSAGE = (
    b"From: Alice <alice@example.com>\r\n"
    b"To: analyst@example.com\r\n"
    b"Subject: operator driven message\r\n"
    b"Date: Wed, 03 Dec 2026 10:00:00 +0000\r\n"
    b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
    b"Message-ID: <analyze1@example.com>\r\n\r\n"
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
            "mailbox_authserv_ids": "mx.google.com",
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


async def _insert_mailbox_evidence(settings: Settings) -> UUID:
    """Insert evidence + parsed row for a mailbox-sourced message.

    The poller is not exercised here: it needs a live IMAPS server. This
    reproduces exactly the state it leaves behind when ``investigate=False``.
    """
    from app.models.email_evidence import SOURCE_MAILBOX
    from app.services.evidence.store import EvidenceStore
    from app.services.ingestion import (
        create_evidence_record,
        parse_published_evidence,
        persist_parse,
        receive_and_publish,
    )
    from sqlalchemy.ext.asyncio import async_sessionmaker

    store = EvidenceStore(settings.evidence_root, settings.max_upload_bytes)
    session_factory = async_sessionmaker(
        engine_for(settings.database_url_test), expire_on_commit=False
    )

    async def _chunks():
        yield MESSAGE

    stored = await receive_and_publish(_chunks(), store)
    evidence_id, _ = await create_evidence_record(
        session_factory, stored, "message/rfc822", SOURCE_MAILBOX
    )
    result = parse_published_evidence(store, stored.storage_id, settings)
    await persist_parse(session_factory, evidence_id, result)
    return evidence_id


def engine_for(url: str):
    return create_async_engine(url, pool_pre_ping=True)


@pytest.fixture
def analyze_settings(tmp_path: Path, clean_tables: None) -> Settings:
    settings = _settings(tmp_path)
    asyncio.run(_reset(settings.database_url_test))
    return settings


@pytest.fixture
def analyze_client(analyze_settings: Settings, monkeypatch: pytest.MonkeyPatch):
    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    with TestClient(create_app(analyze_settings)) as client:
        yield client


@pytest.mark.integration
def test_a_collected_mailbox_message_has_no_score_until_investigated(
    analyze_client: TestClient, analyze_settings: Settings
) -> None:
    """The whole point: fetching must not score."""
    evidence_id = asyncio.run(_insert_mailbox_evidence(analyze_settings))

    item = analyze_client.get("/api/v1/emails").json()["items"][0]

    assert item["id"] == str(evidence_id)
    assert item["score"] is None
    assert item["risk_band"] is None
    # Authentication is still reported: it is read from the parsed header, not
    # from an analysis row that does not exist yet.
    assert item["auth_status"] == "verified"

    # A report cannot be read before the investigation runs.
    assert analyze_client.get(f"/api/v1/emails/{evidence_id}/report").status_code == 409


@pytest.mark.integration
def test_analyze_scores_the_message_and_is_idempotent(
    analyze_client: TestClient, analyze_settings: Settings
) -> None:
    evidence_id = asyncio.run(_insert_mailbox_evidence(analyze_settings))

    first = analyze_client.post(f"/api/v1/emails/{evidence_id}/analyze")
    assert first.status_code == 202
    assert first.json()["status"] == "analysed"
    assert isinstance(first.json()["score"], int)

    item = analyze_client.get("/api/v1/emails").json()["items"][0]
    assert item["score"] == first.json()["score"]
    assert item["risk_band"] == first.json()["risk_band"]

    # Repeating the request must not create a second result.
    second = analyze_client.post(f"/api/v1/emails/{evidence_id}/analyze")
    assert second.status_code == 202
    assert second.json()["score"] == first.json()["score"]
    assert analyze_client.get(f"/api/v1/emails/{evidence_id}/report").status_code == 200


@pytest.mark.integration
def test_analyze_rejects_an_unknown_message(analyze_client: TestClient) -> None:
    missing = UUID("11111111-1111-4111-8111-111111111111")

    assert analyze_client.post(f"/api/v1/emails/{missing}/analyze").status_code == 404


CATEGORIES = {
    "sender",
    "authentication",
    "url",
    "attachment",
    "content",
    "domain",
    "benign",
    "other",
}


@pytest.mark.integration
def test_report_signals_carry_a_category(
    analyze_client: TestClient, analyze_settings: Settings
) -> None:
    evidence_id = asyncio.run(_insert_mailbox_evidence(analyze_settings))
    assert analyze_client.post(f"/api/v1/emails/{evidence_id}/analyze").status_code == 202

    signals = analyze_client.get(f"/api/v1/emails/{evidence_id}/report").json()["signals"]
    assert signals
    for signal in signals:
        assert signal["category"] in CATEGORIES, signal["id"]


@pytest.mark.integration
def test_report_accepts_rows_written_before_categories(
    analyze_client: TestClient, analyze_settings: Settings
) -> None:
    """A stored signal dict with the five old keys deserializes to category None.

    No migration was needed: signals live in JSONB and the schema has no
    ``extra="forbid"``. Old rows re-acquire categories the next time the
    message is analysed.
    """
    from sqlalchemy import text

    evidence_id = asyncio.run(_insert_mailbox_evidence(analyze_settings))
    engine = create_async_engine(analyze_settings.database_url_test, pool_pre_ping=True)

    async def _insert() -> None:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "INSERT INTO analysis_results "
                    "(email_evidence_id, score, risk_band, signals, intelligence_results, "
                    " narrative_status, engine_version) VALUES "
                    "(:eid, 20, 'low', :signals, '{}'::jsonb, 'disabled', '1.0.0')"
                ),
                {
                    "eid": evidence_id,
                    "signals": (
                        '[{"id":"reply_to_mismatch","severity":"high",'
                        '"contribution":20,"reason":"r","evaluated":true}]'
                    ),
                },
            )

    try:
        asyncio.run(_insert())
    finally:
        asyncio.run(engine.dispose())

    response = analyze_client.get(f"/api/v1/emails/{evidence_id}/report")
    assert response.status_code == 200
    signal = response.json()["signals"][0]
    assert signal["category"] is None
