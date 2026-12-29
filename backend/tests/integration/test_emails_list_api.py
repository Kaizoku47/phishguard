"""``GET /api/v1/emails``: the investigation list.

Uses the real test database and the real application. Only metadata is returned:
no bodies, no attachment bytes, no storage identifiers, no mailbox credentials.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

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
    b"Subject: list panel message\r\n"
    b"Date: Wed, 03 Dec 2026 10:00:00 +0000\r\n"
    b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
    b"Message-ID: <list1@example.com>\r\n\r\n"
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


async def _truncate(url: str) -> None:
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


@pytest.fixture
def list_settings(tmp_path: Path, clean_tables: None) -> Settings:
    settings = _settings(tmp_path)
    asyncio.run(_truncate(settings.database_url_test))
    return settings


@pytest.fixture
def list_client(list_settings: Settings, monkeypatch: pytest.MonkeyPatch):
    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    with TestClient(create_app(list_settings)) as client:
        yield client


@pytest.mark.integration
def test_an_empty_list_returns_an_empty_page(list_client: TestClient) -> None:
    response = list_client.get("/api/v1/emails")

    assert response.status_code == 200
    body = response.json()
    assert body == {"items": [], "total": 0, "limit": 25, "offset": 0}


@pytest.mark.integration
def test_an_uploaded_message_appears_with_unverified_authentication(
    list_client: TestClient, list_settings: Settings
) -> None:
    upload = list_client.post(
        "/api/v1/emails",
        content=MESSAGE,
        headers={"Content-Type": "message/rfc822"},
    )
    assert upload.status_code == 201
    email_id = upload.json()["id"]

    body = list_client.get("/api/v1/emails").json()

    assert body["total"] == 1
    item = body["items"][0]
    assert item["id"] == email_id
    assert item["subject"] == "list panel message"
    assert item["from_address"] == "alice@example.com"
    assert item["source"] == "upload"
    # An uploaded Authentication-Results header is never trusted.
    assert item["auth_status"] == "unverified"
    assert item["score"] is not None
    # Metadata only.
    assert "text_body" not in item
    assert "storage_id" not in item


@pytest.mark.integration
def test_a_deleted_message_is_not_listed(
    list_client: TestClient,
) -> None:
    upload = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    )
    email_id = upload.json()["id"]
    assert list_client.delete(f"/api/v1/emails/{email_id}").status_code == 200

    body = list_client.get("/api/v1/emails").json()

    assert body["total"] == 0
    assert body["items"] == []


@pytest.mark.integration
def test_pagination_is_bounded_and_validated(list_client: TestClient) -> None:
    assert list_client.get("/api/v1/emails", params={"limit": 0}).status_code == 422
    assert list_client.get("/api/v1/emails", params={"limit": 101}).status_code == 422
    assert list_client.get("/api/v1/emails", params={"offset": -1}).status_code == 422


@pytest.mark.integration
def test_newest_message_is_first(list_client: TestClient) -> None:
    first = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    ).json()["id"]
    second = list_client.post(
        "/api/v1/emails",
        content=MESSAGE.replace(b"list1@", b"list2@"),
        headers={"Content-Type": "message/rfc822"},
    ).json()["id"]

    items = list_client.get("/api/v1/emails").json()["items"]

    assert [item["id"] for item in items] == [second, first]


@pytest.mark.integration
def test_source_filter_separates_uploads_from_collected_mail(
    list_client: TestClient,
) -> None:
    """The report history and the mailbox inbox must not show each other's rows."""
    upload = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    )
    assert upload.status_code == 201
    email_id = upload.json()["id"]

    uploads = list_client.get("/api/v1/emails", params={"source": "upload"}).json()
    assert [item["id"] for item in uploads["items"]] == [email_id]
    assert uploads["total"] == 1

    mailbox = list_client.get("/api/v1/emails", params={"source": "mailbox"}).json()
    assert mailbox == {"items": [], "total": 0, "limit": 25, "offset": 0}

    # No filter still means "everything", so the behaviour the tests above rely
    # on is unchanged.
    everything = list_client.get("/api/v1/emails").json()
    assert everything["total"] == 1


@pytest.mark.integration
def test_investigated_filter_separates_analyzed_messages(
    list_client: TestClient,
) -> None:
    """An upload is analyzed during ingestion, so it counts as investigated."""
    upload = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    )
    assert upload.status_code == 201
    email_id = upload.json()["id"]

    analyzed = list_client.get("/api/v1/emails", params={"investigated": "true"}).json()
    assert [item["id"] for item in analyzed["items"]] == [email_id]
    assert analyzed["total"] == 1

    pending = list_client.get("/api/v1/emails", params={"investigated": "false"}).json()
    assert pending == {"items": [], "total": 0, "limit": 25, "offset": 0}

    everything = list_client.get("/api/v1/emails").json()
    assert everything["total"] == 1


@pytest.mark.integration
def test_list_includes_the_analyst_verdict(list_client: TestClient) -> None:
    """The inbox labels rows from the list response, so it must carry the verdict."""
    upload = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    )
    email_id = upload.json()["id"]

    before = list_client.get("/api/v1/emails").json()["items"][0]
    assert before["analyst_verdict"] is None

    response = list_client.put(f"/api/v1/emails/{email_id}/verdict", json={"verdict": "malicious"})
    assert response.status_code == 200

    after = list_client.get("/api/v1/emails").json()["items"][0]
    assert after["analyst_verdict"] == "malicious"


@pytest.mark.integration
def test_verdict_filter_separates_labels(list_client: TestClient) -> None:
    """The inbox filter shows one label, or the rows with no label."""
    ids = [
        list_client.post(
            "/api/v1/emails",
            content=MESSAGE.replace(b"list1@", f"verdict{i}@".encode()),
            headers={"Content-Type": "message/rfc822"},
        ).json()["id"]
        for i in range(3)
    ]
    list_client.put(f"/api/v1/emails/{ids[0]}/verdict", json={"verdict": "malicious"})
    list_client.put(f"/api/v1/emails/{ids[1]}/verdict", json={"verdict": "safe"})

    malicious = list_client.get("/api/v1/emails", params={"verdict": "malicious"}).json()
    assert [item["id"] for item in malicious["items"]] == [ids[0]]
    assert malicious["total"] == 1

    safe = list_client.get("/api/v1/emails", params={"verdict": "safe"}).json()
    assert [item["id"] for item in safe["items"]] == [ids[1]]
    assert safe["total"] == 1

    unlabelled = list_client.get("/api/v1/emails", params={"verdict": "none"}).json()
    assert [item["id"] for item in unlabelled["items"]] == [ids[2]]
    assert unlabelled["total"] == 1

    everything = list_client.get("/api/v1/emails").json()
    assert everything["total"] == 3


@pytest.mark.integration
def test_an_unknown_source_returns_an_empty_page(list_client: TestClient) -> None:
    upload = list_client.post(
        "/api/v1/emails", content=MESSAGE, headers={"Content-Type": "message/rfc822"}
    )
    assert upload.status_code == 201

    body = list_client.get("/api/v1/emails", params={"source": "nonsense"}).json()

    assert body["items"] == []
    assert body["total"] == 0
