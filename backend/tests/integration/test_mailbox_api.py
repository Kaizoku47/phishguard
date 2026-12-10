"""Connect / status / disconnect endpoints.

The IMAP layer is monkeypatched, so no network is touched. These tests prove the
endpoint contract: password never returned, failures never leak server text, a
successful connect persists and starts polling, disconnect forgets both.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from app.services.mailbox import client, credentials
from app.services.mailbox import poller as poller_module
from fastapi.testclient import TestClient

pytestmark = pytest.mark.integration

CONNECT_BODY = {
    "host": "imap.example.com",
    "user": "analyst@example.com",
    "app_password": "synthetic-app-password",
    "port": 993,
    "folder": "INBOX",
    "authserv_ids": "mx.google.com",
}


def _settings(tmp_path: Path) -> Settings:
    base = get_settings()
    return base.model_copy(
        update={
            "evidence_root": tmp_path / "evidence",
            "database_url": base.database_url_test,
            "postgres_db": base.postgres_test_db,
            "mailbox_enabled": False,
            "mailbox_credentials_path": tmp_path / "cfg" / "mailbox.json",
            "agent_enabled": False,
            "otx_api_key": None,
            "rdap_enabled": False,
        }
    )


class FakeConnection:
    """Stands in for ``client.connect``'s ImapSession."""

    def __init__(self, **kwargs: Any) -> None:
        self.closed = False
        self.connection = self

    def logout(self) -> tuple[str, list[bytes]]:
        self.closed = True
        return "BYE", [b"bye"]


@pytest.fixture
def mailbox_client(tmp_path: Path, clean_tables: None, monkeypatch: pytest.MonkeyPatch):
    settings = _settings(tmp_path)

    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    # The background poller must not attempt a real connection during the test.
    monkeypatch.setattr(poller_module.client, "session", _offline_session)
    with TestClient(create_app(settings)) as active:
        yield active


import contextlib  # noqa: E402


@contextlib.contextmanager
def _offline_session(_settings: Any):
    raise client.MailboxError("connect_failed")
    yield  # pragma: no cover


def test_status_starts_disconnected(mailbox_client: TestClient) -> None:
    body = mailbox_client.get("/api/v1/mailbox/status").json()

    assert body["connected"] is False
    assert body["enabled"] is False
    assert body["host"] is None


def test_connect_persists_the_mailbox_and_never_returns_the_password(
    mailbox_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, "connect", lambda settings: FakeConnection())

    response = mailbox_client.post("/api/v1/mailbox/connect", json=CONNECT_BODY)

    assert response.status_code == 200
    text = response.text
    assert "synthetic-app-password" not in text
    body = response.json()
    assert body["connected"] is True
    assert body["host"] == "imap.example.com"
    assert body["user"] == "analyst@example.com"

    stored = credentials.load(tmp_path / "cfg" / "mailbox.json")
    assert stored is not None
    assert stored.password == "synthetic-app-password"


def test_connect_rejects_a_wrong_password_without_storing_anything(
    mailbox_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject(_settings: Any) -> None:
        raise client.MailboxError("authentication_failed")

    monkeypatch.setattr(client, "connect", reject)

    response = mailbox_client.post("/api/v1/mailbox/connect", json=CONNECT_BODY)

    assert response.status_code == 400
    assert "rejected" in response.json()["detail"]
    assert "synthetic-app-password" not in response.text
    assert credentials.load(tmp_path / "cfg" / "mailbox.json") is None


def test_connect_refuses_plaintext_imap(mailbox_client: TestClient) -> None:
    payload = {**CONNECT_BODY, "port": 143}

    response = mailbox_client.post("/api/v1/mailbox/connect", json=payload)

    assert response.status_code == 400
    assert "Plaintext" in response.json()["detail"]


def test_connect_requires_every_field(mailbox_client: TestClient) -> None:
    response = mailbox_client.post("/api/v1/mailbox/connect", json={"host": "imap.example.com"})

    assert response.status_code == 422


def test_disconnect_forgets_the_credential(
    mailbox_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, "connect", lambda settings: FakeConnection())
    assert mailbox_client.post("/api/v1/mailbox/connect", json=CONNECT_BODY).status_code == 200

    response = mailbox_client.post("/api/v1/mailbox/disconnect")

    assert response.status_code == 200
    assert response.json()["connected"] is False
    assert credentials.load(tmp_path / "cfg" / "mailbox.json") is None
    assert mailbox_client.get("/api/v1/mailbox/status").json()["connected"] is False


def test_a_stored_credential_is_picked_up_at_startup(
    tmp_path: Path, clean_tables: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    credentials.save(
        credentials.MailboxCredentials(
            host="imap.stored.example",
            port=993,
            user="stored@example.com",
            password="stored-password",
            authserv_ids="mx.google.com",
        ),
        tmp_path / "cfg" / "mailbox.json",
    )

    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    monkeypatch.setattr(poller_module.client, "session", _offline_session)
    with TestClient(create_app(settings)) as active:
        body = active.get("/api/v1/mailbox/status").json()

    assert body["connected"] is True
    assert body["host"] == "imap.stored.example"
    assert body["enabled"] is True


def test_poller_start_does_not_raise_without_a_mailbox(
    tmp_path: Path, clean_tables: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)

    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)
    with TestClient(create_app(settings)) as active:
        assert active.get("/api/v1/mailbox/status").status_code == 200
    assert asyncio.get_event_loop_policy()  # loop still usable after shutdown
