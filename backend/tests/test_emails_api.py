"""Unit tests for local email endpoints A4-A9.

These tests never connect to PostgreSQL and never write to the real evidence
directory. The database and startup recovery are stubbed at the application
boundary; integration behaviour is covered in test_emails_api.py.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from app.api.v1 import emails as emails_module
from app.core.config import Settings
from app.main import create_app
from app.services.analysis import progress
from fastapi.testclient import TestClient


def _settings(root: Path, max_upload_bytes: int = 1024 * 1024) -> Settings:
    return Settings(
        _env_file=None,
        PHISHGUARD_EVIDENCE_ROOT=str(root),
        PHISHGUARD_MAX_UPLOAD_BYTES=max_upload_bytes,
    )


@pytest.fixture
def make_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    async def _noop_recovery(*args: object, **kwargs: object) -> None:
        return None

    async def _noop_dispose(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("app.main.create_engine", lambda settings: object())
    monkeypatch.setattr("app.main.create_session_factory", lambda engine: object())
    monkeypatch.setattr("app.main.dispose_engine", _noop_dispose)
    monkeypatch.setattr("app.main.run_startup_recovery", _noop_recovery)

    def factory(root: Path | None = None, max_upload_bytes: int = 1024 * 1024) -> TestClient:
        settings = _settings(root or tmp_path / "evidence", max_upload_bytes)
        return TestClient(create_app(settings))

    return factory


def test_wrong_content_type_returns_415(make_client) -> None:
    with make_client() as client:
        response = client.post(
            "/api/v1/emails", content=b"x", headers={"Content-Type": "text/plain"}
        )

    assert response.status_code == 415
    assert response.json() == {"detail": "Unsupported media type."}


def test_missing_content_type_is_accepted(make_client, monkeypatch: pytest.MonkeyPatch) -> None:
    called: dict[str, Any] = {}

    async def fake_ingest(chunks, content_type, settings, store, session_factory, semaphore=None):
        called["content_type"] = content_type
        return {
            "id": "6f1c2e44-1b6d-4b3f-9d21-6f2a9b7c1d40",
            "status": "parsed",
            "parse_status": "ok",
            "size_bytes": 4,
            "sha256": "0" * 64,
            "received_at": None,
        }

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with make_client() as client:
        response = client.post("/api/v1/emails", content=b"body")

    assert response.status_code == 201
    assert called["content_type"] is None
    assert "storage_id" not in response.text


def test_oversized_upload_is_rejected_before_database(make_client, tmp_path: Path) -> None:
    with make_client(tmp_path / "evidence", max_upload_bytes=10) as client:
        response = client.post(
            "/api/v1/emails",
            content=b"x" * 11,
            headers={"Content-Type": "message/rfc822"},
        )

    assert response.status_code == 413
    assert response.json() == {"detail": "Message exceeds the maximum allowed size."}


def test_empty_upload_is_rejected(make_client) -> None:
    with make_client() as client:
        response = client.post(
            "/api/v1/emails",
            content=b"",
            headers={"Content-Type": "message/rfc822"},
        )

    assert response.status_code == 422
    assert response.json() == {"detail": "Request could not be processed."}


def test_health_endpoints_remain_public(make_client) -> None:
    with make_client() as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 200


def test_stale_authorization_header_is_not_required_or_rejected(make_client) -> None:
    """Local endpoints ignore obsolete bearer headers instead of 401/403."""
    stale = {"Authorization": "Bearer stale-local-token"}
    with make_client() as client:
        without = client.get("/api/v1/emails/not-a-uuid/report")
        with_header = client.get("/api/v1/emails/not-a-uuid/report", headers=stale)

    assert without.status_code == with_header.status_code == 422
    assert without.json() == with_header.json() == {"detail": "Request could not be processed."}


def test_investigation_progress_returns_only_the_stage(make_client) -> None:
    key = uuid4()
    progress.set_investigation_stage(key, progress.STAGE_INTELLIGENCE_DNS)
    try:
        with make_client() as client:
            active = client.get(f"/api/v1/investigation-progress/{key}")
            idle_key = uuid4()
            idle = client.get(f"/api/v1/investigation-progress/{idle_key}")
            invalid = client.get("/api/v1/investigation-progress/not-a-uuid")
    finally:
        progress.clear_investigation_stage(key)

    assert active.status_code == 200
    assert active.json() == {"stage": "intelligence_dns"}
    assert idle.status_code == 200
    assert idle.json() == {"stage": None}
    assert invalid.status_code == 422


def test_upload_forwards_a_valid_progress_key(make_client, monkeypatch: pytest.MonkeyPatch) -> None:
    key = uuid4()
    called: dict[str, Any] = {}

    async def fake_ingest(
        chunks, content_type, settings, store, session_factory, semaphore=None, progress_key=None
    ):
        called["progress_key"] = progress_key
        return {
            "id": "6f1c2e44-1b6d-4b3f-9d21-6f2a9b7c1d40",
            "status": "parsed",
            "parse_status": "ok",
            "size_bytes": 4,
            "sha256": "0" * 64,
            "received_at": None,
        }

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with make_client() as client:
        response = client.post(
            "/api/v1/emails",
            content=b"body",
            headers={
                "Content-Type": "message/rfc822",
                "X-Investigation-Progress": str(key),
            },
        )

    assert response.status_code == 201
    assert called["progress_key"] == key


def test_upload_ignores_an_invalid_progress_key(
    make_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: dict[str, Any] = {}

    async def fake_ingest(chunks, content_type, settings, store, session_factory, semaphore=None):
        called["called"] = True
        return {
            "id": "6f1c2e44-1b6d-4b3f-9d21-6f2a9b7c1d40",
            "status": "parsed",
            "parse_status": "ok",
            "size_bytes": 4,
            "sha256": "0" * 64,
            "received_at": None,
        }

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with make_client() as client:
        response = client.post(
            "/api/v1/emails",
            content=b"body",
            headers={
                "Content-Type": "message/rfc822",
                "X-Investigation-Progress": "not-a-uuid",
            },
        )

    assert response.status_code == 201
    assert called["called"] is True
